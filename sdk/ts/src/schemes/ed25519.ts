/** Ed25519, through its verifier program. The identity is the 32-byte public key. */
import { PublicKey } from "@solana/web3.js";

import { signed } from "../message.js";
import type { SignBytes, VectorSigner } from "../signer.js";

/** Ed25519. The identity is the 32-byte public key. */
export const ED25519 = new PublicKey("ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG");

/**
 * The signer of a 32-byte public key. `sign` signs the bytes it is given, as
 * any Ed25519 key or wallet does.
 */
export function ed25519Signer(publicKey: Uint8Array, sign: SignBytes): VectorSigner {
  return {
    verifier: ED25519,
    identity: publicKey,
    sign: (message) => sign(signed(message)),
  };
}
