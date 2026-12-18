import { PublicKey } from "@solana/web3.js";

import { exactly } from "../bytes.js";
import { signed, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** Length of an ML-DSA-44 signature. */
export const MLDSA44_SIGNATURE_LEN = 2420;

/** Length of what the account stores: the public key, and the expansion its verifier adds. */
export const MLDSA44_IDENTITY_LEN = 21856;

/** The ML-DSA-44 (FIPS 204) verifier. */
export const MLDSA44 = new PublicKey("MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA");

/**
 * The signer of a 1,312-byte public key. `sign` signs the bytes it is given
 * with an empty context.
 */
export function mldsa44Signer(publicKey: Uint8Array, sign: SignBytes): VectorSigner {
  return vectorSigner({
    verifier: MLDSA44,
    signatureLength: MLDSA44_SIGNATURE_LEN,
    identity: exactly(1312, publicKey, "An ML-DSA-44 public key"),
    identityLength: MLDSA44_IDENTITY_LEN,
    sign: (digest) => sign(signed(digest)),
  });
}
