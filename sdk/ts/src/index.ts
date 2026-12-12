/**
 * Client of the Vector program. A signer names a key and its account;
 * `initialize` creates the account, and `execute` runs instructions as it.
 *
 * This entry point knows no verifier, and treats them all alike. Each scheme
 * with a client here is an entry point of its own. No private key enters any
 * of them: a scheme's signer takes a function that signs bytes.
 *
 * ```ts
 * import { execute } from "@blueshift-gg/vector";
 * import { ed25519Signer } from "@blueshift-gg/vector/ed25519";
 * ```
 */

export {
  NONCE_ACCOUNT_LEN,
  PROGRAM_ID,
  VECTOR_HEADER_LEN,
  VectorError,
  VectorInstruction,
  deserializeNonceAccount,
  deserializeVectorAccount,
  fetchNonceAccount,
  fetchVectorAccount,
  type NonceAccount,
  type VectorAccount,
} from "./account.js";
export {
  execute,
  prepare,
  type Approval,
  type Executed,
  type ExecuteParams,
  type Prepared,
} from "./execute.js";
export {
  createCloseInstruction,
  createCloseNonceInstruction,
  createInitializeNonceInstruction,
  createWithdrawInstruction,
} from "./instructions.js";
export {
  atAddress,
  initialize,
  migrate,
  signed,
  signedHash,
  vectorSigner,
  type SignBytes,
  type VectorSigner,
} from "./signer.js";
export { createV1Transaction, type V1Limits } from "./transaction.js";
