import { PublicKey } from "@solana/web3.js";

import { exactly } from "../bytes.js";
import { signed, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** The EIP-191 verifier: Ethereum wallets. */
export const EIP191 = new PublicKey("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/**
 * The signer of a 20-byte Ethereum address. `sign` is a wallet's
 * `personal_sign` of the bytes it is given: `r || s || v`, 65 bytes.
 */
export function eip191Signer(address: Uint8Array, sign: SignBytes): VectorSigner {
  return vectorSigner({
    verifier: EIP191,
    identity: exactly(20, address, "An Ethereum address"),
    sign: (message) => sign(signed(message)),
  });
}
