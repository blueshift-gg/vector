/** Ed25519, through its verifier program. The identity is the 32-byte public key. */
import { PublicKey } from "@solana/web3.js";
import { ed25519 } from "@noble/curves/ed25519";

import { signed } from "../message.js";

/** Ed25519. The identity is the 32-byte public key. */
export const ED25519 = new PublicKey("7x4nUXXKCHCfg6zCM2eHXcBYFVs7kJWkWqVX5EAR3sNf");

/** Ed25519 identity (32-byte public key) for a private key seed. */
export function ed25519Identity(signingKey: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(signingKey);
}

/**
 * Sign an advance's message (`advanceMessage`): `"vector:" || message`, with an
 * Ed25519 key.
 * @param signingKey 32-byte Ed25519 private key seed
 */
export function signMessageEd25519(signingKey: Uint8Array, message: Uint8Array): Uint8Array {
  return ed25519.sign(signed(message), signingKey);
}
