import { PublicKey } from "@solana/web3.js";

import { signedHash } from "../message.js";
import type { SignBytes, VectorSigner } from "../signer.js";

/** The plain secp256k1 ECDSA verifier. */
export const SECP256K1 = new PublicKey("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

/**
 * The signer of a 33-byte compressed public key. `sign` signs the 32-byte
 * digest it is given, without hashing it again: `r || s`, 64 bytes.
 */
export function secp256k1Signer(publicKey: Uint8Array, sign: SignBytes): VectorSigner {
  return {
    verifier: SECP256K1,
    identity: publicKey,
    sign: (message) => sign(signedHash(message)),
  };
}
