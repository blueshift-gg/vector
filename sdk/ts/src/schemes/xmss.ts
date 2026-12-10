/** DKKW25 generalized XMSS, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedDigest(digest)`, the SHA-256 of
 * `"vector:" || digest`, where `digest` is `rotatingAdvanceVectorDigest`'s.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { Lengths, Scheme, adapterIdentity, adapterScheme } from "../scheme.js";
import { concatBytes } from "../bytes.js";
import {
  adapterSignature,
  createInitializeInstruction,
  createRotatingAdvanceInstruction,
} from "../instructions.js";
import { rotatingAdvanceVectorDigest, signedDigest } from "../digest.js";

/** The XMSS verifier program. */
export const XMSS_VERIFIER = new PublicKey("DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P");

/** Length of an XMSS public key. */
export const XMSS_PUBLIC_KEY_LEN = 41;

// What the account stores is the key, then the lowest leaf that may sign
// next (u32 LE); the next key replaces the whole of it.
const STATE_LEN = XMSS_PUBLIC_KEY_LEN + 4;
const LENGTHS: Lengths = { nextKey: STATE_LEN, signature: 1037 };

/**
 * XMSS. The identity is {@link xmssIdentity} of the first key, for good. The
 * account stores the key and the lowest leaf that may sign next, and every
 * advance carries what they become ({@link xmssNextKey}) as its next key.
 */
// Checked against the programs by `fixtures/program.json`.
export const XMSS: Scheme = adapterScheme(STATE_LEN, LENGTHS);

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum XmssError {
  /** The signature's leaf has signed before. */
  LeafUsed = 0,
  /** The tree's last leaf signed, and the key was not replaced. */
  TreeExhausted = 1,
}

/**
 * What an XMSS account stores: `publicKey`, and `nextLeaf`, the lowest leaf
 * of it that may sign next. An advance signed with leaf `n` carries the same
 * key with `n + 1`, or another key with 0.
 */
export function xmssNextKey(publicKey: Uint8Array, nextLeaf: number): Uint8Array {
  if (publicKey.length !== XMSS_PUBLIC_KEY_LEN) {
    throw new Error(`XMSS public key must be ${XMSS_PUBLIC_KEY_LEN} bytes`);
  }
  const leaf = new Uint8Array(4);
  new DataView(leaf.buffer).setUint32(0, nextLeaf, true);
  return concatBytes(publicKey, leaf);
}

/** The identity of the account whose first key is `publicKey`. */
export function xmssIdentity(publicKey: Uint8Array): Uint8Array {
  return adapterIdentity(XMSS_VERIFIER, LENGTHS, xmssNextKey(publicKey, 0));
}

/** Initialize a stable account with its first signing key. */
export function createInitializeXmss(
  payer: PublicKey,
  publicKey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, XMSS, xmssIdentity(publicKey));
}

/**
 * A persistent hash-based signer: `@blueshift-gg/solana-xmss/signer`'s
 * `SigningKey`, which records each leaf as used before it returns a
 * signature. Never sign with a copy of its key file, or a restored one.
 */
export interface XmssSigner {
  sign(message: Uint8Array): { toBytes(): Uint8Array };
}

/**
 * Sign one signer's digest ({@link signerDigest}): `signedDigest(digest)`.
 * For an advance with several signers. The signature spends its leaf even if
 * the transaction never lands: rebroadcast it unchanged, never sign another
 * digest with the same leaf. Sync it with the account's leaf counter first: `signer.requireNextLeafAtLeast(nextLeaf)`.
 */
export function signDigestXmss(signer: XmssSigner, digest: Uint8Array): Uint8Array {
  return adapterSignature(digest, signer.sign(signedDigest(digest)).toBytes());
}

/**
 * Sign an advance of the account named by `identity` ({@link xmssIdentity}
 * of its first key) and return it. `nextKey` is what the account holds
 * after it ({@link xmssNextKey}): the same key with the leaf after the one
 * `signer` signs with next, or another key with leaf 0; the digest covers
 * it. The account's `Verify`, from `createVerifyInstructions`, goes between
 * `preInstructions` and it. Sync it with the account's leaf counter first: `signer.requireNextLeafAtLeast(nextLeaf)`.
 */
export function signAdvanceInstructionXmss(
  signer: XmssSigner,
  identity: Uint8Array,
  nonce: Uint8Array,
  nextKey: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction {
  const digest = rotatingAdvanceVectorDigest(
    XMSS,
    nonce,
    identity,
    nextKey,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  return createRotatingAdvanceInstruction(
    XMSS,
    identity,
    nextKey,
    signDigestXmss(signer, digest),
    validUntil
  );
}
