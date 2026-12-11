/**
 * The account as an owner: the calldata of its calls (ERC-7821) and what its key signs for ERC-1271
 * (ERC-7739). Mirrors `crates/mze-sign` and OpenZeppelin's `ERC7821` and `ERC7739`.
 *
 *   user operation callData   execute(BATCH_MODE, abi.encode(Execution[]))         encodeExecute
 *   personal-sign hash        sign personalSignDigest(account, hash)                accountSignature
 *   EIP-712 hash of an app    sign typedDataSignDigest(account, app, contents, type)
 *                             then encodeTypedDataSignature(...)
 *
 * Both ERC-1271 digests are EIP-712 hashes under the account's own domain, so a signature for one
 * account is refused by any other with the same key, and is never a valid user operation signature.
 */
import { keccak256 } from "./leanSphincs.ts";
import { hexBytes } from "./publicInputs.ts";
import type { Hex } from "./types.ts";

/** One call: ERC-7579 `Execution`. */
export type Call = { target: Hex; value: bigint; data: Hex };

/** An EIP-712 domain with name, version, chain id and verifying contract (no salt). */
export type Domain = { name: string; version: string; chainId: bigint; verifyingContract: Hex };

const toHex = (b: Uint8Array): Hex => `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
const utf8 = (s: string) => new TextEncoder().encode(s);
const keccakHex = (b: Uint8Array): Hex => toHex(keccak256(b));
const word = (x: bigint): Uint8Array => {
  if (x < 0n || x >= 1n << 256n) throw new Error("uint256 out of range");
  return hexBytes(`0x${x.toString(16).padStart(64, "0")}`, 32);
};
const addressWord = (a: Hex): Uint8Array => {
  const w = new Uint8Array(32);
  w.set(hexBytes(a, 20), 12);
  return w;
};
const bytesOf = (h: Hex): Uint8Array => (h === "0x" ? new Uint8Array() : hexBytes(h, (h.length - 2) / 2));
const pad32 = (b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(Math.ceil(b.length / 32) * 32);
  out.set(b);
  return out;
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

// ------------------------------------------------------------------ calls (ERC-7821)

/** `abi.encode(calls)` for an `Execution[]`. */
export function encodeCalls(calls: readonly Call[]): Uint8Array {
  const tuples = calls.map((c) => {
    const data = bytesOf(c.data);
    return concat([addressWord(c.target), word(c.value), word(0x60n), word(BigInt(data.length)), pad32(data)]);
  });
  const offsets: Uint8Array[] = [];
  let offset = 32n * BigInt(calls.length);
  for (const t of tuples) {
    offsets.push(word(offset));
    offset += BigInt(t.length);
  }
  return concat([word(0x20n), word(BigInt(calls.length)), ...offsets, ...tuples]);
}

/** ERC-7821 batch mode: call type `0x01`, no opData. */
export const BATCH_MODE: Hex = `0x01${"0".repeat(62)}`;

/** The account's calldata to run `calls` in order: a user operation's `callData`. */
export function encodeExecute(calls: readonly Call[]): Hex {
  const data = encodeCalls(calls);
  const selector = keccak256(utf8("execute(bytes32,bytes)")).subarray(0, 4);
  return toHex(concat([selector, hexBytes(BATCH_MODE, 32), word(0x40n), word(BigInt(data.length)), pad32(data)]));
}

/** The call that makes `newSignerKey` the account's key (`setSigner(bytes32)`, to itself). */
export function setSignerCall(account: Hex, newSignerKey: Hex): Call {
  const selector = keccak256(utf8("setSigner(bytes32)")).subarray(0, 4);
  return { target: account, value: 0n, data: toHex(concat([selector, hexBytes(newSignerKey, 32)])) };
}

// ------------------------------------------------------------------ ERC-1271 (ERC-7739)

/** The account's EIP-712 domain: `EIP712("HashSigAccount", "1")`. */
export function accountDomain(chainId: bigint, account: Hex): Domain {
  return { name: "HashSigAccount", version: "1", chainId, verifyingContract: account };
}

const domainFields = (d: Domain): Uint8Array =>
  concat([keccak256(utf8(d.name)), keccak256(utf8(d.version)), word(d.chainId), addressWord(d.verifyingContract)]);

/** The EIP-712 domain separator. */
export function domainSeparator(d: Domain): Hex {
  const typehash = keccak256(
    utf8("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
  );
  return keccakHex(concat([typehash, domainFields(d)]));
}

/** `keccak256("\x19\x01" || separator || structHash)`. */
export function typedDataHash(separator: Hex, structHash: Hex): Hex {
  return keccakHex(concat([Uint8Array.of(0x19, 0x01), hexBytes(separator, 32), hexBytes(structHash, 32)]));
}

/**
 * What the key signs so that `isValidSignature(hash, sig)` holds for a personal-sign (EIP-191) `hash`.
 * The ERC-1271 signature is the account signature of this digest, as is.
 */
export function personalSignDigest(account: Domain, hash: Hex): Hex {
  const typehash = keccak256(utf8("PersonalSign(bytes prefixed)"));
  return typedDataHash(domainSeparator(account), keccakHex(concat([typehash, hexBytes(hash, 32)])));
}

function contentsName(contentsType: string): string {
  const name = contentsType.slice(0, contentsType.indexOf("("));
  if (!name || !contentsType.endsWith(")") || /[ ,)\0]/.test(name)) {
    throw new Error("contents type must be `Name(...)...`");
  }
  return name;
}

/**
 * What the key signs so that `isValidSignature(typedDataHash(appSeparator, contentsHash), sig)` holds:
 * ERC-7739 `TypedDataSign` nesting the app's struct and the account's domain. `contentsType` is the
 * app struct's full EIP-712 type, for example `Grant(address grantee,bytes32 scope,uint64 expiry)`.
 */
export function typedDataSignDigest(account: Domain, appSeparator: Hex, contentsHash: Hex, contentsType: string): Hex {
  const name = contentsName(contentsType);
  const typehash = keccak256(
    utf8(
      `TypedDataSign(${name} contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)${contentsType}`,
    ),
  );
  const structHash = keccakHex(
    concat([typehash, hexBytes(contentsHash, 32), domainFields(account), new Uint8Array(32)]),
  );
  return typedDataHash(appSeparator, structHash);
}

/**
 * The ERC-1271 signature from the account signature of `typedDataSignDigest(...)`:
 * `accountSignature || appSeparator || contentsHash || contentsType || uint16(length)`.
 */
export function encodeTypedDataSignature(
  accountSignature: Hex,
  appSeparator: Hex,
  contentsHash: Hex,
  contentsType: string,
): Hex {
  contentsName(contentsType);
  const descr = utf8(contentsType);
  if (descr.length > 0xffff) throw new Error("contents type too long");
  return toHex(
    concat([
      bytesOf(accountSignature),
      hexBytes(appSeparator, 32),
      hexBytes(contentsHash, 32),
      descr,
      Uint8Array.of(descr.length >> 8, descr.length & 0xff),
    ]),
  );
}
