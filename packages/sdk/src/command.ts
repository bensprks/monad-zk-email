import type { Address, Hex } from "./types.ts";

/** Fields the Subject command binds. Mirrors `DkimPublicInputs.command` and `mze_dkim::statement::Command`. */
export interface Command {
  newKey: Hex; // 32 bytes
  account: Address;
  chainId: bigint;
  nonce: bigint;
  expiry: bigint; // unix seconds
  module: Address;
}

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const HEX20 = /^0x[0-9a-fA-F]{40}$/;

function lowerHex(value: string, pattern: RegExp, what: string): string {
  if (!pattern.test(value)) throw new Error(`invalid ${what}: ${value}`);
  return value.toLowerCase();
}

function dec(v: bigint, what: string): string {
  if (v < 0n) throw new Error(`negative ${what}`);
  return v.toString(10);
}

/**
 * The exact Subject the owner must send. Contracts hash this text (after relaxed header
 * canonicalization, which collapses whitespace and unfolds lines) with SHA-256.
 */
export function commandText(c: Command): string {
  return (
    `monad-zk-email: set key ${lowerHex(c.newKey, HEX32, "newKey")}` +
    ` for account ${lowerHex(c.account, HEX20, "account")}` +
    ` on chain ${dec(c.chainId, "chainId")}` +
    ` nonce ${dec(c.nonce, "nonce")}` +
    ` expires ${dec(c.expiry, "expiry")}` +
    ` via ${lowerHex(c.module, HEX20, "module")}`
  );
}

/** SHA-256 of the command text, as the circuit exposes it. */
export async function commandHash(c: Command): Promise<Uint8Array> {
  const bytes = new TextEncoder().encode(commandText(c));
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

/** Parses a relaxed Subject value; returns null unless it is exactly a command. */
export function parseCommand(subject: string): Command | null {
  const w = subject.split(" ");
  const fixed: [number, string][] = [
    [0, "monad-zk-email:"], [1, "set"], [2, "key"], [4, "for"], [5, "account"],
    [7, "on"], [8, "chain"], [10, "nonce"], [12, "expires"], [14, "via"],
  ];
  if (w.length !== 16 || fixed.some(([i, t]) => w[i] !== t)) return null;
  const num = (s: string | undefined) => (s !== undefined && /^(0|[1-9][0-9]*)$/.test(s) ? BigInt(s) : null);
  const [chainId, nonce, expiry] = [num(w[9]), num(w[11]), num(w[13])];
  if (chainId === null || nonce === null || expiry === null) return null;
  const c = { newKey: w[3] as Hex, account: w[6] as Address, chainId, nonce, expiry, module: w[15] as Address };
  try {
    return commandText(c) === subject ? c : null;
  } catch {
    return null;
  }
}

/**
 * A `mailto:` link that opens the owner's mail client with the command prefilled. `to` is any
 * address that will hand the received email to a prover (a relayer inbox, or the owner's own).
 */
export function mailtoLink(to: string, c: Command, body = "Sent to change the key of my Monad account."): string {
  const q = new URLSearchParams({ subject: commandText(c), body });
  return `mailto:${encodeURIComponent(to)}?${q.toString().replaceAll("+", "%20")}`;
}
