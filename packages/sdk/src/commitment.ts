/**
 * Email commitment and nullifier (layout v2). Mirrors `crates/mze-dkim/src/statement.rs`; see
 * `docs/public-inputs.md`.
 *
 *   EmailCommit(salt, A)    = SHA-256("MZEC" || 00000002 || salt[32] || len(A)[1] || A zero padded to 120)
 *   EmailNullifier(salt, h) = SHA-256("MZEN" || 00000002 || salt[32] || h[32]),  h = SHA-256(signed headers)
 *
 * The version is a 4-byte big-endian word, so the salt and h start on 32-bit word boundaries.
 */
import { hexBytes } from "./publicInputs.ts";
import type { Hex } from "./types.ts";

export const VERSION = 2;
const VERSION_BYTES = Uint8Array.of(0, 0, 0, VERSION);
export const MAX_ADDRESS_BYTES = 120;

const PREFIX_COMMIT = new TextEncoder().encode("MZEC");
const PREFIX_NULLIFIER = new TextEncoder().encode("MZEN");

const toHex = (b: Uint8Array): Hex => `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;

async function sha256(parts: Uint8Array[]): Promise<Hex> {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return toHex(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", buf)));
}

/** A fresh 32-byte secret salt. Keep it: proving needs it, and it hides the address on chain. */
export function randomSalt(): Hex {
  return toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

/** The `bytes32` to pass to `EmailRecoveryModule.configure`. The address is lowercased. */
export async function emailCommitment(salt: Hex, address: string): Promise<Hex> {
  const a = new TextEncoder().encode(address.toLowerCase());
  if (a.length === 0 || a.length > MAX_ADDRESS_BYTES) throw new Error("address length");
  const padded = new Uint8Array(MAX_ADDRESS_BYTES);
  padded.set(a);
  return sha256([PREFIX_COMMIT, VERSION_BYTES, hexBytes(salt, 32), Uint8Array.of(a.length), padded]);
}

/** The nullifier of an email whose signed headers hash to `headerDigest`. */
export async function emailNullifier(salt: Hex, headerDigest: Hex): Promise<Hex> {
  return sha256([PREFIX_NULLIFIER, VERSION_BYTES, hexBytes(salt, 32), hexBytes(headerDigest, 32)]);
}
