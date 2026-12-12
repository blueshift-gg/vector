/** DKKW25 generalized XMSS, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedHash(message)`, the SHA-256 of
 * `"vector:" || message`, where `message` is `advanceMessage`'s.
 */
import { PublicKey } from "@solana/web3.js";

import { concatBytes, view } from "../bytes.js";
import { signedHash } from "../message.js";

/** Length of an XMSS public key. */
export const XMSS_PUBLIC_KEY_LEN = 41;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum XmssError {
  /** The signature's leaf has signed before. */
  LeafUsed = 0,
  /** The tree's last leaf signed, and the key was not replaced. */
  TreeExhausted = 1,
}

/**
 * XMSS. The identity is {@link xmssIdentity} of the first key, for good. The
 * account stores the key and the lowest leaf that may sign next (u32 LE),
 * and every advance carries what they become ({@link xmssNextKey}) as its
 * next key.
 */
export const XMSS = new PublicKey("DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P");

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
  view(leaf).setUint32(0, nextLeaf, true);
  return concatBytes(publicKey, leaf);
}

/**
 * The identity of the account whose first key is `publicKey`: the key, with
 * every leaf unused.
 */
export function xmssIdentity(publicKey: Uint8Array): Uint8Array {
  return xmssNextKey(publicKey, 0);
}

/**
 * A persistent hash-based signer: `@blueshift-gg/solana-xmss/signer`'s
 * `SigningKey`, which records each leaf as used before it returns a
 * signature. Never sign with a copy of its key file, or a restored one.
 */
export interface XmssSigner {
  sign(digest: Uint8Array): { toBytes(): Uint8Array };
}

/**
 * Sign an advance's message (`advanceMessage`): `signedHash(message)`.
 * The signature spends its leaf even if the transaction never lands:
 * rebroadcast it unchanged, never sign another message with the same leaf.
 * Sync the signer with the account's leaf counter first:
 * `signer.requireNextLeafAtLeast(nextLeaf)`. The advance carries what the
 * account stores next (`nextKey`, {@link xmssNextKey}): the same key with the
 * leaf after the one that signs, or another key with leaf 0.
 */
export function signMessageXmss(signer: XmssSigner, message: Uint8Array): Uint8Array {
  return signer.sign(signedHash(message)).toBytes();
}
