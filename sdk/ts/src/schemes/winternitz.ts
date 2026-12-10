/** DKKW25 one-time Winternitz, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedDigest(digest)`, the SHA-256 of
 * `"vector:" || digest`, where `digest` is `rotatingAdvanceVectorDigest`'s.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { Lengths, Scheme, adapterIdentity, adapterScheme } from "../scheme.js";
import {
  adapterSignature,
  createInitializeInstruction,
  createRotatingAdvanceInstruction,
} from "../instructions.js";
import { rotatingAdvanceVectorDigest, signedDigest } from "../digest.js";

/** The Winternitz verifier program. */
export const WINTERNITZ_VERIFIER = new PublicKey("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

const LENGTHS: Lengths = { nextKey: 41, signature: 849 };

/**
 * Winternitz. The identity is {@link winternitzIdentity} of the first key,
 * for good. The account stores the key that signs next, and every advance
 * carries the one after it as its next key.
 */
// Checked against the programs by `fixtures/program.json`.
export const WINTERNITZ: Scheme = adapterScheme(41, LENGTHS);

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum WinternitzError {
  /** The next key is the key that just signed. */
  KeyReused = 0,
}

/** The identity of the account whose first key is `publicKey`. */
export function winternitzIdentity(publicKey: Uint8Array): Uint8Array {
  return adapterIdentity(WINTERNITZ_VERIFIER, LENGTHS, publicKey);
}

/** Initialize a stable account with its first signing key. */
export function createInitializeWinternitz(
  payer: PublicKey,
  publicKey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, WINTERNITZ, winternitzIdentity(publicKey));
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
 * Sign one signer's digest ({@link signerDigest}): `signedDigest(digest)`.
 * For an advance with several signers. The signature spends its leaf even if
 * the transaction never lands: rebroadcast it unchanged, never sign another
 * digest with the same leaf.
 */
export function signDigestWinternitz(signer: WinternitzSigner, digest: Uint8Array): Uint8Array {
  return adapterSignature(digest, signer.sign(signedDigest(digest)).toBytes());
}

/**
 * Sign an advance of the account named by `identity`
 * ({@link winternitzIdentity} of its first key) and return it. `nextKey` is
 * the key the account holds after it, another than the one that signs; the
 * digest covers it. The account's `Verify`, from `createVerifyInstructions`,
 * goes between `preInstructions` and it.
 */
export function signAdvanceInstructionWinternitz(
  signer: WinternitzSigner,
  identity: Uint8Array,
  nonce: Uint8Array,
  nextKey: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction {
  const digest = rotatingAdvanceVectorDigest(
    WINTERNITZ,
    nonce,
    identity,
    nextKey,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  return createRotatingAdvanceInstruction(
    WINTERNITZ,
    identity,
    nextKey,
    signDigestWinternitz(signer, digest),
    validUntil
  );
}
