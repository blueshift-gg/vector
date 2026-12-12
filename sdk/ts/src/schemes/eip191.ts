/**
 * secp256k1 + EIP-191, through its verifier program. The identity is the
 * 20-byte Ethereum address, and what is signed is the message in a
 * personal-sign envelope.
 */
import { PublicKey } from "@solana/web3.js";

import { signed } from "../message.js";
import type { SignBytes, VectorSigner } from "../signer.js";

/** secp256k1 ECDSA in an EIP-191 envelope. The identity is the 20-byte ETH address. */
export const EIP191 = new PublicKey("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/**
 * The signer of a 20-byte Ethereum address. `sign` is a wallet's
 * `personal_sign` of the bytes it is given: `r || s || v`, 65 bytes.
 */
export function eip191Signer(address: Uint8Array, sign: SignBytes): VectorSigner {
  return {
    verifier: EIP191,
    identity: address,
    sign: (message) => sign(signed(message)),
  };
}
