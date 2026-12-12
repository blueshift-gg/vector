/**
 * ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
 *
 * The account is the public key's. It also stores the key expanded, which
 * the verifier adds as the account is created
 * (`createInitializeInstructions`): {@link MLDSA44_IDENTITY_LEN} bytes in
 * all.
 */
import { PublicKey } from "@solana/web3.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

import { signed } from "../message.js";

/** ML-DSA-44 public key length. */
export const MLDSA44_PUBLIC_KEY_LEN = 1312;
/** Length of what the account stores: the public key and its expansion. */
export const MLDSA44_IDENTITY_LEN = 21856;
/** Length of a signature. */
export const MLDSA44_SIGNATURE_LEN = 2420;

/** ML-DSA-44. The identity is the public key. */
export const MLDSA44 = new PublicKey("8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x");

// ── Keys and signing ─────────────────────────────────────────────────

/** ML-DSA-44 keypair: 2,560-byte secret + 1,312-byte public key. */
export interface MlDsa44Keypair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** Generate an ML-DSA-44 keypair (FIPS 204 Algorithm 1; 32-byte seed). */
export function mldsa44Keygen(seed?: Uint8Array): MlDsa44Keypair {
  const kp = seed ? ml_dsa44.keygen(seed) : ml_dsa44.keygen();
  return {
    secretKey: Uint8Array.from(kp.secretKey),
    publicKey: Uint8Array.from(kp.publicKey),
  };
}

/**
 * Sign an advance's message (`advanceMessage`) with an ML-DSA-44 keypair:
 * `"vector:" || message`, empty context. The 2,420-byte signature needs a V1
 * transaction.
 */
export function signMessageMlDsa44(keypair: MlDsa44Keypair, message: Uint8Array): Uint8Array {
  return Uint8Array.from(ml_dsa44.sign(signed(message), keypair.secretKey));
}
