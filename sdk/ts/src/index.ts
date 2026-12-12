/**
 * Client helpers for the Vector program: build its instructions and compute
 * the messages it checks.
 *
 * One program serves every signing scheme, and checks no signature: an
 * account names the verifier program of its scheme. An account is named by
 * its verifier and its identity, the key it was created with: the PDA seeds
 * are `["vector", sha256(verifier || identity)]`.
 *
 * This entry point knows no verifier: everything here takes a verifier's
 * address, and treats them all alike. Each scheme with a client here is an
 * entry point of its own, which pulls in only that scheme's crypto:
 *
 * ```ts
 * import { signAdvanceInstructions } from "@blueshift-gg/vector";
 * import { ED25519, signMessageEd25519 } from "@blueshift-gg/vector/ed25519";
 * ```
 */

export * from "./account.js";
export * from "./instructions.js";
export * from "./message.js";
export * from "./transaction.js";
