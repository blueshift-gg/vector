import { PublicKey } from "@solana/web3.js";

import { exactly } from "../bytes.js";
import { signedHash, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** Length of a secp256k1 signature: r and s. */
export const SECP256K1_SIGNATURE_LEN = 64;

/** The plain secp256k1 ECDSA verifier. */
export const SECP256K1 = new PublicKey("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

/**
 * The signer of a 33-byte compressed public key. `sign` signs the 32-byte
 * digest it is given, without hashing it again: `r || s`, 64 bytes.
 */
export function secp256k1Signer(publicKey: Uint8Array, sign: SignBytes): VectorSigner {
  return vectorSigner({
    verifier: SECP256K1,
    signatureLength: SECP256K1_SIGNATURE_LEN,
    identity: exactly(33, publicKey, "A compressed secp256k1 public key"),
    sign: (digest) => sign(signedHash(digest)),
  });
}
