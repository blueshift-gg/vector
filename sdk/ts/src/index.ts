/**
 * Client of the Vector program. A key is a public key of one verifier; its
 * account is `vector(key)`. `account.initialize` creates it, and `execute`
 * runs instructions as it.
 *
 * It knows no verifier, and treats them all alike: each verifier's package
 * (`@blueshift-gg/vector-ed25519` and the like) makes its keys. No private
 * key enters either: an approval's `sign` signs bytes.
 *
 * ```ts
 * import { defaultValidUntil, execute, fetchVectorAccount, vector } from "@blueshift-gg/vector";
 * import { ed25519 } from "@blueshift-gg/vector-ed25519";
 *
 * const account = vector(ed25519(publicKey));
 * const { nonce } = await fetchVectorAccount(connection, account.address);
 * await execute({
 *   signers: [{ ...account.at(nonce), sign: (message) => wallet.signMessage(message) }],
 *   feePayer,
 *   instructions,
 *   validUntil: await defaultValidUntil(connection),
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
  VALID_FOR,
  cancel,
  defaultValidUntil,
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
  type StateUpdate,
} from "./key.js";
export { createV1Transaction, type V1Limits } from "./transaction.js";
