/**
 * Client of the Vector program. A key is a public key of one verifier; its
 * account is `vector(key)`. `account.initialize` creates it, and `execute`
 * runs instructions as it.
 *
 * This entry point knows no verifier, and treats them all alike. Each scheme
 * with a client here is an entry point of its own. No private key enters any
 * of them: an approval's `sign` signs bytes.
 *
 * ```ts
 * import { execute, vector } from "@blueshift-gg/vector";
 * import { ed25519 } from "@blueshift-gg/vector/ed25519";
 *
 * const account = vector(ed25519(publicKey));
 * await execute({
 *   signers: [{ ...account.at(nonce), sign: (message) => wallet.signMessage(message) }],
 *   feePayer,
 *   instructions,
 * });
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
  type Executed,
  type ExecuteParams,
  type Prepared,
  type PrepareParams,
  type SigningApproval,
} from "./execute.js";
export {
  createCloseInstruction,
  createCloseNonceInstruction,
  createInitializeNonceInstruction,
  createWithdrawInstruction,
} from "./instructions.js";
export {
  signed,
  signedHash,
  vector,
  verifierKey,
  type Account,
  type Approval,
  type Key,
  type SignBytes,
} from "./signer.js";
export { createV1Transaction, type V1Limits } from "./transaction.js";
