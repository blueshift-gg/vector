/**
 * ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
 *
 * The account is the public key's. It also stores the key expanded, which
 * the verifier adds as the account is created
 * (`createInitializeInstructions`): {@link MLDSA44_IDENTITY_LEN} bytes in
 * all.
 */
import { PublicKey } from "@solana/web3.js";

import { signed } from "../message.js";
import type { SignBytes, VectorSigner } from "../signer.js";

/** ML-DSA-44 public key length. */
export const MLDSA44_PUBLIC_KEY_LEN = 1312;
/** Length of what the account stores: the public key and its expansion. */
export const MLDSA44_IDENTITY_LEN = 21856;
/** Length of a signature. */
export const MLDSA44_SIGNATURE_LEN = 2420;

/** ML-DSA-44. The identity is the public key. */
export const MLDSA44 = new PublicKey("MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA");

/**
 * The signer of a 1,312-byte public key. `sign` signs the bytes it is given
 * with an empty context.
 */
export function mldsa44Signer(publicKey: Uint8Array, sign: SignBytes): VectorSigner {
  return {
    verifier: MLDSA44,
    identity: publicKey,
    identityLength: MLDSA44_IDENTITY_LEN,
    sign: (message) => sign(signed(message)),
  };
}
