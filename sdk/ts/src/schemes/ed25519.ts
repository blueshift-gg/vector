import { PublicKey } from "@solana/web3.js";

import { exactly } from "../bytes.js";
import { signed, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** The Ed25519 verifier. */
export const ED25519 = new PublicKey("ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG");

/**
 * The signer of a 32-byte public key. `sign` signs the bytes it is given, as
 * any Ed25519 key or wallet does.
 */
export function ed25519Signer(publicKey: Uint8Array, sign: SignBytes): VectorSigner {
  return vectorSigner({
    verifier: ED25519,
    identity: exactly(32, publicKey, "An Ed25519 public key"),
    sign: (message) => sign(signed(message)),
  });
}
