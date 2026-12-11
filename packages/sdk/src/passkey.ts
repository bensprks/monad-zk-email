/**
 * leanSPHINCS keys from a passkey, through Mera (`@category-labs/mera`). Mirrors `crates/mze-sign`.
 *
 *   prfSalt        = SHA-256("monad-zk-email.leansphincs.prf.v1")
 *   prf            = the passkey's WebAuthn PRF output for prfSalt (32 bytes)
 *   seed(index)    = SHA-256("MZES" || 00000001 || prf[32] || index[4, big-endian])
 *
 * The salt differs from Mera's default, so these keys are unrelated to the passkey's Mera EVM and
 * Solana keys. A synced passkey gives the same seed on every device, which leanSPHINCS allows: it is
 * stateless. A new `index` gives an unrelated key from the same passkey, for rotation.
 *
 * The seed goes to a leanSPHINCS signer (for example `leansphincs-rs` built for WebAssembly), whose
 * public key gives `signerKey`. Hold the seed only while signing.
 *
 * Losing the passkey loses these keys. Two ways out of Mera, both while the passkey still works:
 *
 *   export  `exportPasskeySecret` returns the PRF output itself. Kept offline, it gives every key's
 *           seed (`seedFromPrf`, or `mze-sign seed-from-prf`) without the passkey. Anyone holding it
 *           controls the account.
 *   eject   a user operation with `setSignerCall(account, signerKey(publicKey))` for a key not from
 *           the passkey (`./owner.ts`); after it, the passkey's keys no longer sign for the account.
 */
import { createPasskeyWithPrfOutput, getPasskeyPrfOutput, type PasskeyCredentialMetadata } from "@category-labs/mera";

import type { Hex } from "./types.ts";

export const PRF_SALT_LABEL = "monad-zk-email.leansphincs.prf.v1";
const SEED_PREFIX = Uint8Array.of(0x4d, 0x5a, 0x45, 0x53, 0, 0, 0, 1); // "MZES" || 00000001

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data));
}

/** The 32-byte PRF salt to evaluate on the passkey. */
export function prfSalt(): Promise<Uint8Array<ArrayBuffer>> {
  return sha256(new TextEncoder().encode(PRF_SALT_LABEL));
}

/** The seed of key `index` from a PRF output for `prfSalt()`. */
export async function seedFromPrf(prfOutput: Uint8Array, index = 0): Promise<Uint8Array<ArrayBuffer>> {
  if (prfOutput.length !== 32) throw new Error("PRF output is 32 bytes");
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new Error("index is a uint32");
  const buf = new Uint8Array(SEED_PREFIX.length + 32 + 4);
  buf.set(SEED_PREFIX);
  buf.set(prfOutput, SEED_PREFIX.length);
  new DataView(buf.buffer).setUint32(SEED_PREFIX.length + 32, index);
  const seed = await sha256(buf);
  buf.fill(0);
  return seed;
}

type CreateOptions = Omit<Parameters<typeof createPasskeyWithPrfOutput>[0], "prfSalt"> & { index?: number };
type GetOptions = Omit<Parameters<typeof getPasskeyPrfOutput>[0], "prfSalt"> & { index?: number };

/** Creates a passkey and returns its credential and the seed of key `index` (default 0). */
export async function createPasskeyKeySeed({
  index = 0,
  ...options
}: CreateOptions): Promise<{ credential: PasskeyCredentialMetadata; seed: Uint8Array<ArrayBuffer> }> {
  const { prfOutput, prfSalt: _salt, ...credential } = await createPasskeyWithPrfOutput({
    ...options,
    prfSalt: await prfSalt(),
  });
  try {
    return { credential, seed: await seedFromPrf(prfOutput, index) };
  } finally {
    prfOutput.fill(0);
  }
}

/** Asks a passkey (`credential`, or any for `rpId`) for the seed of key `index` (default 0). */
export async function getPasskeyKeySeed({
  index = 0,
  ...options
}: GetOptions): Promise<{ credentialId: string; seed: Uint8Array<ArrayBuffer> }> {
  const { credentialId, prfOutput } = await getPasskeyPrfOutput({ ...options, prfSalt: await prfSalt() });
  try {
    return { credentialId, seed: await seedFromPrf(prfOutput, index) };
  } finally {
    prfOutput.fill(0);
  }
}

/**
 * Asks a passkey for its PRF output for `prfSalt()`, the secret all its keys come from, for the user
 * to keep offline. Show it only on the user's request.
 */
export async function exportPasskeySecret(
  options: Omit<GetOptions, "index">,
): Promise<{ credentialId: string; secret: Hex }> {
  const { credentialId, prfOutput } = await getPasskeyPrfOutput({ ...options, prfSalt: await prfSalt() });
  try {
    return { credentialId, secret: `0x${Array.from(prfOutput, (x) => x.toString(16).padStart(2, "0")).join("")}` };
  } finally {
    prfOutput.fill(0);
  }
}
