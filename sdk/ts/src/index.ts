/**
 * Client helpers for the Vector program: build its instructions and compute
 * the messages it checks.
 *
 * One program serves every signing scheme, and checks no signature: an
 * account names the verifier program of its scheme. An account is named by
 * its verifier and its identity, the key it was created with: the PDA seeds
 * are `["vector", sha256(verifier || identity)]`.
 *
 * Everything is exported here. Each scheme can also be imported on its own,
 * which pulls in only that scheme's crypto:
 *
 * ```ts
 * import { ED25519, signAdvanceInstructionsEd25519 } from "@blueshift-gg/vector";
 * import { ED25519, signAdvanceInstructionsEd25519 } from "@blueshift-gg/vector/ed25519";
 * ```
 */

export * from "./scheme.js";
export * from "./instructions.js";
export * from "./message.js";
export * from "./verify.js";
export * from "./transaction.js";

export * from "./schemes/ed25519.js";
export * from "./schemes/eip191.js";
export * from "./schemes/secp256k1.js";
export * from "./schemes/winternitz.js";
export * from "./schemes/xmss.js";

export * from "./schemes/falcon512.js";
export * from "./schemes/mldsa44.js";
