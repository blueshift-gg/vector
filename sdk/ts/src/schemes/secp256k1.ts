/**
 * Plain secp256k1 ECDSA, through its verifier program. The identity is the
 * 33-byte compressed public key.
 */
import { PublicKey } from "@solana/web3.js";
import { secp256k1 } from "@noble/curves/secp256k1";

import { sha256 } from "../bytes.js";
import { signed } from "../message.js";

/** Plain secp256k1 ECDSA. The identity is the 33-byte compressed pubkey. */
export const SECP256K1 = new PublicKey("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

/** The 33-byte compressed public key (the identity) of a private key. */
export function secp256k1CompressedPubkey(privateKey: Uint8Array): Uint8Array {
  return secp256k1.getPublicKey(privateKey, true);
}

/**
 * Sign an advance's message (`advanceMessage`) with a plain secp256k1 key: the
 * 64-byte `(r, s)` over the SHA-256 of `"vector:" || message`.
 */
export function signMessageSecp256k1(privateKey: Uint8Array, message: Uint8Array): Uint8Array {
  return secp256k1.sign(sha256(signed(message)), privateKey).toBytes("compact");
}
