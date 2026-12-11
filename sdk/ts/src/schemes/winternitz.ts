/** DKKW25 one-time Winternitz, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedDigest(digest)`, the SHA-256 of
 * `"vector:" || digest`, where `digest` is `rotatingAdvanceVectorDigest`'s.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import * as winternitz from "@blueshift-gg/solana-winternitz";

import { RejectedError, Scheme, checkEntry } from "../scheme.js";
import { bytesEqual } from "../bytes.js";
import { createInitializeInstruction, createMultiAdvanceInstructions } from "../instructions.js";
import { rotatingAdvanceVectorDigest, signedDigest } from "../digest.js";

/** The Winternitz verifier program. */
export const WINTERNITZ_VERIFIER = new PublicKey("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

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
export const WINTERNITZ: Scheme = {
  verifier: WINTERNITZ_VERIFIER,
  verify(key, entry) {
    checkEntry({ key: 41, signature: 849, rotates: true }, key, entry);
    // `verify` throws when it fails.
    winternitz.VerifyingKey.fromBytes(key).verify(
      signedDigest(entry.digest),
      winternitz.Signature.fromBytes(entry.signature)
    );
    if (bytesEqual(entry.nextKey!, key)) {
      throw new RejectedError(WinternitzError.KeyReused, "winternitz: the next key is the key that signed");
    }
    return true;
  },
};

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
  sign(message: Uint8Array): { toBytes(): Uint8Array };
}

/**
 * Sign one signer's digest (`signerDigest`): `signedDigest(digest)`.
 * For an advance with several signers. The signature spends its leaf even if
 * the transaction never lands: rebroadcast it unchanged, never sign another
 * digest with the same leaf.
 */
export function signDigestWinternitz(signer: WinternitzSigner, digest: Uint8Array): Uint8Array {
  return signer.sign(signedDigest(digest)).toBytes();
}

/**
 * Sign an advance of the account named by `identity`, its first key: its
 * `Verify`, then the advance, to put together after `preInstructions`.
 * `nextKey` is the key the account stores after it, another than the one
 * that signs; the digest covers it.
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
  const { message, digest } = rotatingAdvanceVectorDigest(
    WINTERNITZ,
    nonce,
    identity,
    nextKey,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signDigestWinternitz(signer, digest);
  return createMultiAdvanceInstructions(
    message,
    [{ scheme: WINTERNITZ, identity, nextKey, signature }],
    validUntil
  );
}
