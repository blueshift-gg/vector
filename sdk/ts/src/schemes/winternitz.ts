/** DKKW25 one-time Winternitz, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedHash(message)`, the SHA-256 of
 * `"vector:" || message`, where `message` is `advanceMessage`'s.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";

import { Scheme } from "../scheme.js";
import { createInitializeInstruction, createAdvanceInstructions } from "../instructions.js";
import { advanceMessage, signedHash } from "../message.js";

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
export const WINTERNITZ: Scheme = new PublicKey("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/** Initialize a stable account with its first signing key. */
export function createInitializeWinternitz(
  payer: PublicKey,
  publicKey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, WINTERNITZ, publicKey);
}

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
 * For an advance with several signers. The signature spends its leaf even if
 * the transaction never lands: rebroadcast it unchanged, never sign another
 * message with the same leaf.
 */
export function signMessageWinternitz(signer: WinternitzSigner, message: Uint8Array): Uint8Array {
  return signer.sign(signedHash(message)).toBytes();
}

/**
 * Sign an advance of the account named by `identity`, its first key: its
 * `Verify`, then the advance, to put together after `preInstructions`.
 * `nextKey` is the key the account stores after it, another than the one
 * that signs; the message covers it.
 */
export function signAdvanceInstructionsWinternitz(
  signer: WinternitzSigner,
  identity: Uint8Array,
  nonce: Uint8Array,
  nextKey: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const message = advanceMessage(
    [{ scheme: WINTERNITZ, identity, nextKey, nonce }],
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signMessageWinternitz(signer, message);
  return createAdvanceInstructions(
    message,
    [{ scheme: WINTERNITZ, identity, nextKey, signature }],
    validUntil
  );
}
