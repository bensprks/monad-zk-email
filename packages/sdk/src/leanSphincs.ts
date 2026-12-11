/**
 * The account's key and signature encodings (`contracts/src/HashSigAccount.sol`). Signing itself is
 * done by a leanSPHINCS signer (`ethereum/lean-sphincs`); these helpers only frame its inputs and
 * outputs.
 *
 *   public key        P[18] || root[18]                                   (36 bytes)
 *   message           hash[32] || 00000000                                (the 36 bytes leanSPHINCS signs)
 *   signerKey         keccak256(P || root)                                (what the account stores)
 *   account signature verifier[20] || uint16 keyLength || publicKey || sig
 *                     = 0 || 36 || P || root || leanSPHINCS signature      (5,704 bytes, built-in scheme)
 *
 * Verifier zero is the account's built-in leanSPHINCS check. Any other verifier is an ERC-7913
 * contract, and the key is then `keccak256(abi.encode(verifier, keccak256(publicKey)))`
 * (`externalSignerKey`): moving the account to another scheme is a `setSigner` like any other.
 * The hash is a user operation hash, or for ERC-1271 an ERC-7739 digest (`./owner.ts`).
 */
import { hexBytes } from "./publicInputs.ts";
import type { Hex } from "./types.ts";

export const PUBLIC_KEY_BYTES = 36;
export const MESSAGE_BYTES = 36;
export const LEAN_SIGNATURE_BYTES = 5646;
/** An account signature with the built-in scheme. */
export const ACCOUNT_SIGNATURE_BYTES = 22 + PUBLIC_KEY_BYTES + LEAN_SIGNATURE_BYTES;
const ZERO_ADDRESS: Hex = `0x${"00".repeat(20)}`;

const toHex = (b: Uint8Array): Hex => `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;

/** The 36 bytes a leanSPHINCS key signs for a 32-byte `hash`: `hash || 00000000`. */
export function message(hash: Hex): Uint8Array {
  const m = new Uint8Array(MESSAGE_BYTES);
  m.set(hexBytes(hash, 32));
  return m;
}

const bytesOf = (b: Hex | Uint8Array): Uint8Array => {
  if (typeof b !== "string") return b;
  if ((b.length - 2) % 2 !== 0) throw new Error("hex string has an odd number of digits");
  return b === "0x" ? new Uint8Array() : hexBytes(b, (b.length - 2) / 2);
};

/** `signerKey` for a 36-byte leanSPHINCS public key under the built-in scheme: `keccak256(P || root)`. */
export function signerKey(publicKey: Hex | Uint8Array): Hex {
  const pk = bytesOf(publicKey);
  if (pk.length !== PUBLIC_KEY_BYTES) throw new Error("leanSPHINCS public key is 36 bytes");
  return toHex(keccak256(pk));
}

/** `signerKey` for a public key under an ERC-7913 verifier: `keccak256(abi.encode(verifier, keccak256(publicKey)))`. */
export function externalSignerKey(verifier: Hex, publicKey: Hex | Uint8Array): Hex {
  const v = hexBytes(verifier, 20);
  const pk = bytesOf(publicKey);
  if (v.every((x) => x === 0)) throw new Error("verifier zero is the built-in scheme: use signerKey");
  if (pk.length === 0) throw new Error("an ERC-7913 public key is not empty");
  const pre = new Uint8Array(64);
  pre.set(v, 12);
  pre.set(keccak256(pk), 32);
  return toHex(keccak256(pre));
}

/**
 * An account signature: `verifier || uint16 keyLength || publicKey || signature`. With the default
 * verifier (zero), the built-in scheme: a 36-byte leanSPHINCS public key and its 5,646-byte signature.
 */
export function encodeAccountSignature(
  publicKey: Hex | Uint8Array,
  signature: Hex | Uint8Array,
  verifier: Hex = ZERO_ADDRESS,
): Hex {
  const v = hexBytes(verifier, 20);
  const pk = bytesOf(publicKey);
  const sig = bytesOf(signature);
  if (v.every((x) => x === 0)) {
    if (pk.length !== PUBLIC_KEY_BYTES) throw new Error("leanSPHINCS public key is 36 bytes");
    if (sig.length !== LEAN_SIGNATURE_BYTES) throw new Error("leanSPHINCS signature is 5646 bytes");
  } else if (pk.length === 0 || pk.length > 0xffff) {
    throw new Error("an ERC-7913 public key is 1 to 65,535 bytes");
  }
  const out = new Uint8Array(22 + pk.length + sig.length);
  out.set(v);
  out[20] = pk.length >> 8;
  out[21] = pk.length & 0xff;
  out.set(pk, 22);
  out.set(sig, 22 + pk.length);
  return toHex(out);
}

// Keccak-256 (the original padding, as the EVM's KECCAK256), for `signerKey`.

const MASK = (1n << 64n) - 1n;
const ROTATIONS = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const ROUND_CONSTANTS: bigint[] = (() => {
  const rc: bigint[] = [];
  let r = 1;
  for (let i = 0; i < 24; i++) {
    let c = 0n;
    for (let j = 0; j < 7; j++) {
      if (r & 1) c |= 1n << BigInt((1 << j) - 1);
      r = r & 0x80 ? ((r << 1) ^ 0x71) & 0xff : (r << 1) & 0xff;
    }
    rc.push(c);
  }
  return rc;
})();

const rotl = (x: bigint, n: number): bigint => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK);

function keccakF(a: bigint[]): void {
  const lane = (i: number): bigint => a[i]!;
  for (let round = 0; round < 24; round++) {
    const c = [0, 1, 2, 3, 4].map((x) => lane(x) ^ lane(x + 5) ^ lane(x + 10) ^ lane(x + 15) ^ lane(x + 20));
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5]! ^ rotl(c[(x + 1) % 5]!, 1);
      for (let y = 0; y < 25; y += 5) a[x + y] = lane(x + y) ^ d;
    }
    const b = new Array<bigint>(25).fill(0n);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(lane(x + 5 * y), ROTATIONS[x + 5 * y]!);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 25; y += 5) a[x + y] = b[x + y]! ^ (~b[((x + 1) % 5) + y]! & MASK & b[((x + 2) % 5) + y]!);
    }
    a[0] = lane(0) ^ ROUND_CONSTANTS[round]!;
  }
}

export function keccak256(data: Uint8Array): Uint8Array {
  const rate = 136;
  const padded = new Uint8Array((Math.floor(data.length / rate) + 1) * rate);
  padded.set(data);
  padded[data.length] = padded[data.length]! ^ 0x01;
  padded[padded.length - 1] = padded[padded.length - 1]! ^ 0x80;
  const state = new Array<bigint>(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let w = 0n;
      for (let k = 7; k >= 0; k--) w = (w << 8n) | BigInt(padded[off + 8 * i + k]!);
      state[i] = state[i]! ^ w;
    }
    keccakF(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((state[i >> 3]! >> BigInt(8 * (i & 7))) & 0xffn);
  return out;
}
