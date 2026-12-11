/** DKKW25 generalized XMSS, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedDigest(digest)`, the SHA-256 of
 * `"vector:" || digest`, where `digest` is `rotatingAdvanceVectorDigest`'s.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import * as xmss from "@blueshift-gg/solana-xmss";

import { RejectedError, Scheme, checkEntry } from "../scheme.js";
import { bytesEqual, concatBytes } from "../bytes.js";
import { createInitializeInstruction, createMultiAdvanceInstructions } from "../instructions.js";
import { rotatingAdvanceVectorDigest, signedDigest } from "../digest.js";

/** The XMSS verifier program. */
export const XMSS_VERIFIER = new PublicKey("DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P");

/** Length of an XMSS public key. */
export const XMSS_PUBLIC_KEY_LEN = 41;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum XmssError {
  /** The signature's leaf has signed before. */
  LeafUsed = 0,
  /** The tree's last leaf signed, and the key was not replaced. */
  TreeExhausted = 1,
}

const u32 = (bytes: Uint8Array, littleEndian: boolean) =>
  new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, littleEndian);

/**
 * XMSS. The identity is {@link xmssIdentity} of the first key, for good. The
 * account stores the key and the lowest leaf that may sign next (u32 LE),
 * and every advance carries what they become ({@link xmssNextKey}) as its
 * next key.
 */
export const XMSS: Scheme = {
  verifier: XMSS_VERIFIER,
  /**
   * The leaf must not have signed, and the next identity is the same key at
   * the leaf after it, or another key at leaf 0.
   */
  verify(stored, entry) {
    checkEntry({ key: XMSS_PUBLIC_KEY_LEN + 4, signature: 1037, rotates: true }, stored, entry);
    const key = stored.subarray(0, XMSS_PUBLIC_KEY_LEN);
    // The signature's leaf: its first four bytes, big-endian.
    const leaf = u32(entry.signature, false);
    if (leaf < u32(stored.subarray(XMSS_PUBLIC_KEY_LEN), true)) {
      throw new RejectedError(XmssError.LeafUsed, `xmss: leaf ${leaf} has signed before`);
    }
    // `verify` throws when it fails.
    xmss.VerifyingKey.fromBytes(key).verify(
      signedDigest(entry.digest),
      xmss.Signature.fromBytes(entry.signature)
    );

    const next = entry.nextKey!;
    const nextLeaf = u32(next.subarray(XMSS_PUBLIC_KEY_LEN), true);
    if (!bytesEqual(next.subarray(0, XMSS_PUBLIC_KEY_LEN), key)) return nextLeaf === 0;
    if (leaf + 1 >= xmss.LEAVES) {
      throw new RejectedError(XmssError.TreeExhausted, "xmss: the last leaf must rotate the key");
    }
    return nextLeaf === leaf + 1;
  },
};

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

/**
 * The identity of the account whose first key is `publicKey`: the key, with
 * every leaf unused.
 */
export function xmssIdentity(publicKey: Uint8Array): Uint8Array {
  return xmssNextKey(publicKey, 0);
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
 * Sign one signer's digest (`signerDigest`): `signedDigest(digest)`.
 * For an advance with several signers. The signature spends its leaf even if
 * the transaction never lands: rebroadcast it unchanged, never sign another
 * digest with the same leaf. Sync it with the account's leaf counter first: `signer.requireNextLeafAtLeast(nextLeaf)`.
 */
export function signDigestXmss(signer: XmssSigner, digest: Uint8Array): Uint8Array {
  return signer.sign(signedDigest(digest)).toBytes();
}

/**
 * Sign an advance of the account named by `identity` ({@link xmssIdentity}
 * of its first key): its `Verify`, then the advance, to put together after
 * `preInstructions`. `nextKey` is what the account stores after it
 * ({@link xmssNextKey}): the same key with the leaf after the one `signer`
 * signs with next, or another key with leaf 0; the digest covers it. Sync it
 * with the account's leaf counter first: `signer.requireNextLeafAtLeast(nextLeaf)`.
 */
export function signAdvanceInstructionsXmss(
  signer: XmssSigner,
  identity: Uint8Array,
  nonce: Uint8Array,
  nextKey: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const { message, digest } = rotatingAdvanceVectorDigest(
    XMSS,
    nonce,
    identity,
    nextKey,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signDigestXmss(signer, digest);
  return createMultiAdvanceInstructions(
    message,
    [{ scheme: XMSS, identity, nextKey, signature }],
    validUntil
  );
}
