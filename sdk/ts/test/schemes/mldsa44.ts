import { PublicKey } from "@solana/web3.js";

import { exactly } from "../../src/bytes.js";
import { verifierKey, type Key } from "../../src/key.js";

/** Length of an ML-DSA-44 signature. */
export const MLDSA44_SIGNATURE_LEN = 2420;

/** Length of what the account stores: the public key, and the expansion its verifier adds. */
export const MLDSA44_IDENTITY_LEN = 21856;

/** The ML-DSA-44 (FIPS 204) verifier. */
export const MLDSA44 = new PublicKey("MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA");

/** A 1,312-byte public key. Its private key signs the message with an empty context. */
export function mldsa44(publicKey: Uint8Array): Key {
  return verifierKey({
    verifier: MLDSA44,
    signatureLength: MLDSA44_SIGNATURE_LEN,
    identity: exactly(1312, publicKey, "An ML-DSA-44 public key"),
    identityLength: MLDSA44_IDENTITY_LEN,
  });
}
