/**
 * Layout v1 of the DKIM statement's `uint32[]` public inputs. Mirrors
 * `contracts/src/lib/DkimPublicInputs.sol` and `crates/mze-dkim/src/statement.rs`; see
 * `docs/public-inputs.md`.
 */
import type { Hex } from "./types.ts";

export const LAYOUT = {
  modulus: { offset: 0, count: 187 }, // 11-bit limbs, least significant first
  domainLen: { offset: 187, count: 1 },
  domain: { offset: 188, count: 21 }, // 3 bytes per element, big-endian, zero padded
  selectorLen: { offset: 209, count: 1 },
  selector: { offset: 210, count: 21 },
  commitment: { offset: 231, count: 8 }, // Rescue-24 lanes, lane 0 first
  commandHash: { offset: 239, count: 16 }, // SHA-256 as 16-bit limbs, most significant first
  nullifier: { offset: 255, count: 8 }, // Rescue-24 lanes, lane 0 first
} as const;

export const PUBLIC_INPUT_COUNT = 263;
export const KOALABEAR_P = 0x7f000001;
const NAME_MAX = 63;

export interface Statement {
  modulus: Uint8Array; // 256 bytes, big-endian
  domain: string;
  selector: string;
  commitment: Hex; // bytes32, every 4-byte lane < p
  commandHash: Uint8Array; // 32 bytes
  nullifier: Hex; // bytes32, every 4-byte lane < p
}

function hexBytes(h: Hex, n: number): Uint8Array {
  if (!new RegExp(`^0x[0-9a-fA-F]{${2 * n}}$`).test(h)) throw new Error(`expected ${n} bytes`);
  return Uint8Array.from({ length: n }, (_, i) => parseInt(h.slice(2 + 2 * i, 4 + 2 * i), 16));
}

function lanes(h: Hex): number[] {
  const b = hexBytes(h, 32);
  const view = new DataView(b.buffer);
  return Array.from({ length: 8 }, (_, i) => {
    const v = view.getUint32(4 * i);
    if (v >= KOALABEAR_P) throw new Error("non-canonical digest lane");
    return v;
  });
}

function name(s: string): number[] {
  if (!/^[a-z0-9._-]{1,63}$/.test(s) || s.length > NAME_MAX) throw new Error(`non-canonical DKIM name: ${s}`);
  const b = new TextEncoder().encode(s);
  const out = [b.length];
  for (let k = 0; k < 21; k++) out.push(((b[3 * k] ?? 0) << 16) | ((b[3 * k + 1] ?? 0) << 8) | (b[3 * k + 2] ?? 0));
  return out;
}

export function modulusLimbs(modulus: Uint8Array): number[] {
  if (modulus.length !== 256) throw new Error("modulus must be 256 bytes");
  let n = 0n;
  for (const byte of modulus) n = (n << 8n) | BigInt(byte);
  return Array.from({ length: 187 }, (_, i) => Number((n >> BigInt(11 * i)) & 0x7ffn));
}

export function encodePublicInputs(s: Statement): number[] {
  if (s.commandHash.length !== 32) throw new Error("commandHash must be 32 bytes");
  const out = [
    ...modulusLimbs(s.modulus),
    ...name(s.domain),
    ...name(s.selector),
    ...lanes(s.commitment),
    ...Array.from({ length: 16 }, (_, i) => (s.commandHash[2 * i]! << 8) | s.commandHash[2 * i + 1]!),
    ...lanes(s.nullifier),
  ];
  if (out.length !== PUBLIC_INPUT_COUNT) throw new Error("layout length");
  return out;
}
