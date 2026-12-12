/**
 * Client helpers for the Vector program. `execute` runs instructions as the
 * accounts of any keys; the functions below it build each instruction and the
 * message on their own.
 *
 * One program serves every signing scheme, and checks no signature: an
 * account names the verifier program of its scheme. An account is named by
 * its verifier and its identity, the key it was created with: the PDA seeds
 * are `["vector", sha256(verifier || identity)]`.
 *
 * This entry point knows no verifier: everything here takes a verifier's
 * address, and treats them all alike. Each scheme with a client here is an
 * entry point of its own. No private key enters any of them: a scheme's
 * signer takes a function that signs bytes.
 *
 * ```ts
 * import { execute, vectorAddress } from "@blueshift-gg/vector";
 * import { ed25519Signer } from "@blueshift-gg/vector/ed25519";
 * ```
 */

export * from "./account.js";
export * from "./instructions.js";
export * from "./message.js";
export * from "./signer.js";
export * from "./transaction.js";
