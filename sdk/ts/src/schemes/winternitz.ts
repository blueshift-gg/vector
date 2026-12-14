import { PublicKey } from "@solana/web3.js";

import { exactly } from "../bytes.js";
import { signedHash, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** Length of a Winternitz signature. */
export const WINTERNITZ_SIGNATURE_LEN = 849;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum WinternitzError {
  /** The next key is the key that just signed. */
  KeyReused = 0,
}

/** The Winternitz verifier. */
export const WINTERNITZ = new PublicKey("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/**
 * The signer of the account whose first key was `identity`. `nextKey` is the
 * public key that signs after this one.
 *
 * `sign` is the current key's, of the 32-byte digest it is given. Use one that
 * records the key as used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-winternitz/signer`, and never a copy of its key file.
 * The signature spends the key even if the transaction never lands: send the
 * same one again, and never sign another digest with that key.
 */
export function winternitzSigner(
  identity: Uint8Array,
  nextKey: Uint8Array,
  sign: SignBytes
): VectorSigner {
  return vectorSigner({
    verifier: WINTERNITZ,
    signatureLength: WINTERNITZ_SIGNATURE_LEN,
    identity: exactly(41, identity, "A Winternitz public key"),
    nextKey: exactly(41, nextKey, "The next Winternitz public key"),
    sign: (digest) => sign(signedHash(digest)),
  });
}
