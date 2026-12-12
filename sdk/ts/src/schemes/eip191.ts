/**
 * secp256k1 + EIP-191, through its verifier program. The identity is the
 * 20-byte Ethereum address, and what is signed is the message in a
 * personal-sign envelope.
 */
import { PublicKey } from "@solana/web3.js";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";

import { concatBytes } from "../bytes.js";
import { signed } from "../message.js";

/** secp256k1 ECDSA in an EIP-191 envelope. The identity is the 20-byte ETH address. */
export const EIP191 = new PublicKey("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/** The 20-byte Ethereum address (the identity) of a private key. */
export function eip191EthAddress(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.getPublicKey(privateKey, false); // uncompressed, 65 bytes
  const hash = keccak_256(pubkey.slice(1)); // remove 0x04 prefix
  return hash.slice(12, 32); // last 20 bytes
}

const EIP191_PREFIX = new TextEncoder().encode(
  "\x19Ethereum Signed Message:\n39"
);

/**
 * `keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || message)`: what
 * an EIP-191 signer actually signs. A wallet's `personal_sign` over the 39
 * bytes `"vector:" || message` ({@link signed}) signs exactly this.
 * Exported for signers that take a prehash.
 */
export function eip191EnvelopeHash(message: Uint8Array): Uint8Array {
  return keccak_256(concatBytes(EIP191_PREFIX, signed(message)));
}

/**
 * Sign an advance's message (`advanceMessage`) as `personal_sign` of
 * `"vector:" || message`: `r || s || v`, 65 bytes.
 * @param privateKey 32-byte secp256k1 private key
 */
export function signMessageEip191(privateKey: Uint8Array, message: Uint8Array): Uint8Array {
  const sig = secp256k1.sign(eip191EnvelopeHash(message), privateKey);
  // `v` is the recovery id, 0..=3; the program takes 27..=30 as the same.
  return concatBytes(sig.toCompactRawBytes(), Uint8Array.of(sig.recovery));
}
