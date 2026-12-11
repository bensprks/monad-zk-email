/**
 * The account's leanSPHINCS encodings (`contracts/src/HashSigAccount.sol`). Signing itself is done by a
 * leanSPHINCS signer (`ethereum/lean-sphincs`); these helpers only frame its inputs and outputs.
 *
 *   public key        P[18] || root[18]                          (36 bytes)
 *   signerKey         keccak256(P || root)                       (what the account stores)
 *   message           m0[32] || tag[4]                           (the 36 bytes leanSPHINCS signs)
 *   account signature P || root || leanSPHINCS signature[5646]   (5,682 bytes)
 *
 * The tag says what is signed, so a signature for one use never passes as another:
 *
 *   00000000  user operation   m0 = userOpHash
 *   00000001  ERC-1271 hash    m0 = signedHashMessage(chainId, account, hash)
 *   00000002  relayed calls    m0 = executeMessage(chainId, account, calls, nonce, deadline)
 */
import { hexBytes } from "./publicInputs.ts";
import type { Hex } from "./types.ts";

export const PUBLIC_KEY_BYTES = 36;
export const MESSAGE_BYTES = 36;
export const LEAN_SIGNATURE_BYTES = 5646;
export const ACCOUNT_SIGNATURE_BYTES = PUBLIC_KEY_BYTES + LEAN_SIGNATURE_BYTES;

const toHex = (b: Uint8Array): Hex => `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;

/** The last 4 bytes of a signed message (`HashSigAccount.TAG_*`). */
export const Tag = { UserOp: 0, SignedHash: 1, Execute: 2 } as const;
export type Tag = (typeof Tag)[keyof typeof Tag];

/** The 36 bytes a leanSPHINCS key signs: `m0 || tag`. */
export function message(m0: Hex, tag: Tag): Uint8Array {
  const m = new Uint8Array(MESSAGE_BYTES);
  m.set(hexBytes(m0, 32));
  new DataView(m.buffer).setUint32(32, tag);
  return m;
}

/** The 36-byte message a leanSPHINCS key signs for the user operation hashing to `userOpHash`. */
export function userOpMessage(userOpHash: Hex): Uint8Array {
  return message(userOpHash, Tag.UserOp);
}

/** One call of `executeWithSig`: `HashSigAccount.Call`. */
export type Call = { target: Hex; value: bigint; data: Hex };

const utf8 = (s: string) => new TextEncoder().encode(s);
const word = (x: bigint): Uint8Array => {
  if (x < 0n || x >= 1n << 256n) throw new Error("uint256 out of range");
  return hexBytes(`0x${x.toString(16).padStart(64, "0")}`, 32);
};
const addressWord = (a: Hex): Uint8Array => {
  const w = new Uint8Array(32);
  w.set(hexBytes(a, 20), 12);
  return w;
};
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

/** `abi.encode(calls)` for a `HashSigAccount.Call[]`. */
export function encodeCalls(calls: readonly Call[]): Uint8Array {
  const tuples = calls.map((c) => {
    const data = c.data === "0x" ? new Uint8Array() : hexBytes(c.data, (c.data.length - 2) / 2);
    const padded = new Uint8Array(Math.ceil(data.length / 32) * 32);
    padded.set(data);
    return concat([addressWord(c.target), word(c.value), word(0x60n), word(BigInt(data.length)), padded]);
  });
  const offsets: Uint8Array[] = [];
  let offset = 32n * BigInt(calls.length);
  for (const t of tuples) {
    offsets.push(word(offset));
    offset += BigInt(t.length);
  }
  return concat([word(0x20n), word(BigInt(calls.length)), ...offsets, ...tuples]);
}

/** `m0` for `isValidSignature(hash, ...)` on `account`: what the key signs, tagged `Tag.SignedHash`. */
export function signedHashMessage(chainId: bigint, account: Hex, hash: Hex): Hex {
  return toHex(
    keccak256(concat([hexBytes(SIGNED_HASH_TYPEHASH, 32), word(chainId), addressWord(account), hexBytes(hash, 32)])),
  );
}

/** `m0` for `executeWithSig(calls, nonce, deadline, ...)` on `account`, tagged `Tag.Execute`. */
export function executeMessage(
  chainId: bigint,
  account: Hex,
  calls: readonly Call[],
  nonce: bigint,
  deadline: bigint,
): Hex {
  return toHex(
    keccak256(
      concat([
        hexBytes(EXECUTE_TYPEHASH, 32),
        word(chainId),
        addressWord(account),
        keccak256(encodeCalls(calls)),
        word(nonce),
        word(deadline),
      ]),
    ),
  );
}

/** `signerKey` for a 36-byte leanSPHINCS public key: pass it to the factory or to `setSigner`. */
export function signerKey(publicKey: Hex | Uint8Array): Hex {
  const pk = typeof publicKey === "string" ? hexBytes(publicKey, PUBLIC_KEY_BYTES) : publicKey;
  if (pk.length !== PUBLIC_KEY_BYTES) throw new Error("leanSPHINCS public key is 36 bytes");
  return toHex(keccak256(pk));
}

/** `userOp.signature`: the public key followed by the leanSPHINCS signature. */
export function encodeAccountSignature(publicKey: Hex | Uint8Array, signature: Hex | Uint8Array): Hex {
  const pk = typeof publicKey === "string" ? hexBytes(publicKey, PUBLIC_KEY_BYTES) : publicKey;
  const sig = typeof signature === "string" ? hexBytes(signature, LEAN_SIGNATURE_BYTES) : signature;
  if (pk.length !== PUBLIC_KEY_BYTES) throw new Error("leanSPHINCS public key is 36 bytes");
  if (sig.length !== LEAN_SIGNATURE_BYTES) throw new Error("leanSPHINCS signature is 5646 bytes");
  const out = new Uint8Array(ACCOUNT_SIGNATURE_BYTES);
  out.set(pk);
  out.set(sig, PUBLIC_KEY_BYTES);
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

// After Keccak-256's tables, which module evaluation reaches in order.
export const SIGNED_HASH_TYPEHASH = toHex(
  keccak256(utf8("HashSigAccount.SignedHash(uint256 chainId,address account,bytes32 hash)")),
);
export const EXECUTE_TYPEHASH = toHex(
  keccak256(
    utf8("HashSigAccount.Execute(uint256 chainId,address account,bytes32 callsHash,uint256 nonce,uint256 deadline)"),
  ),
);
