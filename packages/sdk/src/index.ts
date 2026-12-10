export type { Address, Hex } from "./types.ts";
export { type Command, commandHash, commandText, mailtoLink, parseCommand } from "./command.ts";
export {
  emailCommitment,
  emailNullifier,
  MAX_ADDRESS_BYTES,
  randomSalt,
  VERSION,
} from "./commitment.ts";
export {
  encodePublicInputs,
  hashLimbs,
  KOALABEAR_P,
  LAYOUT,
  LAYOUT_NAME,
  modulusLimbs,
  PUBLIC_INPUT_COUNT,
  type Statement,
} from "./publicInputs.ts";
