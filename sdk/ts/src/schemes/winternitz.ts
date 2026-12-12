/** DKKW25 one-time Winternitz, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedHash(message)`, the SHA-256 of
 * `"vector:" || message`, where `message` is `advanceMessage`'s.
 */
import { PublicKey } from "@solana/web3.js";

import { signedHash } from "../message.js";
import type { SignBytes, VectorSigner } from "../signer.js";

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum WinternitzError {
  /** The next key is the key that just signed. */
  KeyReused = 0,
}

/**
 * Winternitz. The identity is the first key, for good. The account stores
 * the key that signs next, and every advance carries the one after it as its
 * next key.
 */
export const WINTERNITZ = new PublicKey("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/**
 * The signer of the account whose first key was `identity`. `nextKey` is the
 * public key that signs after this one.
 *
 * `sign` is the current key's, of the 32-byte digest it is given. Use one that
 * records the key as used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-winternitz/signer`, and never a copy of its key file.
 * The signature spends the key even if the transaction never lands: send the
 * same one again, and never sign another message with that key.
 */
export function winternitzSigner(
  identity: Uint8Array,
  nextKey: Uint8Array,
  sign: SignBytes
): VectorSigner {
  return { verifier: WINTERNITZ, identity, nextKey, sign: (message) => sign(signedHash(message)) };
}
