import { PublicKey } from "@solana/web3.js";

import { exactly } from "../../src/bytes.js";
import { verifierKey, type Key } from "../../src/key.js";

/** Length of an EIP-191 signature: r, s, and the recovery id. */
export const EIP191_SIGNATURE_LEN = 65;

/** The EIP-191 verifier: Ethereum wallets. */
export const EIP191 = new PublicKey("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/**
 * A 20-byte Ethereum address. Its signature is a wallet's `personal_sign` of
 * the message: `r || s || v`, 65 bytes.
 */
export function eip191(address: Uint8Array): Key {
  return verifierKey({
    verifier: EIP191,
    signatureLength: EIP191_SIGNATURE_LEN,
    identity: exactly(20, address, "An Ethereum address"),
  });
}
