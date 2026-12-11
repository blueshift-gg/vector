/** DKKW25 one-time Winternitz, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedHash(message)`, the SHA-256 of
 * `"vector:" || message`, where `message` is `advanceMessage`'s.
 */
import { PublicKey } from "@solana/web3.js";

import { signedHash } from "../message.js";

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
 * A persistent hash-based signer: `@blueshift-gg/solana-winternitz/signer`'s
 * `SigningKey`, which records its one use before it returns a
 * signature. Never sign with a copy of its key file, or a restored one.
 */
export interface WinternitzSigner {
  sign(digest: Uint8Array): { toBytes(): Uint8Array };
}

/**
 * Sign an advance's message (`advanceMessage`): `signedHash(message)`.
 * The signature spends its key even if the transaction never lands:
 * rebroadcast it unchanged, never sign another message with the same key.
 * The advance carries the key the account stores next (`nextKey`), another
 * than the one that signs.
 */
export function signMessageWinternitz(signer: WinternitzSigner, message: Uint8Array): Uint8Array {
  return signer.sign(signedHash(message)).toBytes();
}
