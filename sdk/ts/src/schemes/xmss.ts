/** DKKW25 generalized XMSS, through its verifier program. Signing state belongs to the caller's persistent signer.
 *
 * A one-time key signs 32 bytes: `signedHash(message)`, the SHA-256 of
 * `"vector:" || message`, where `message` is `advanceMessage`'s.
 */
import { PublicKey } from "@solana/web3.js";

import { concatBytes, view } from "../bytes.js";
import { signedHash } from "../message.js";
import type { SignBytes, VectorSigner } from "../signer.js";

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
export const XMSS = new PublicKey("xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt");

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
 * The signer of the account whose first public key was `firstKey`. `nextKey`
 * is {@link xmssNextKey} of what signs after this: the same key with the leaf
 * after the one `sign` uses, or another key with 0.
 *
 * `sign` signs the 32-byte digest it is given. Use a signer that records each
 * leaf as used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-xmss/signer`, and never a copy of its key file. Bring
 * it up to the account's leaf first (`requireNextLeafAtLeast`). The signature
 * spends its leaf even if the transaction never lands: send the same one
 * again, and never sign another message with that leaf.
 */
export function xmssSigner(
  firstKey: Uint8Array,
  nextKey: Uint8Array,
  sign: SignBytes
): VectorSigner {
  return {
    verifier: XMSS,
    identity: xmssIdentity(firstKey),
    nextKey,
    sign: (message) => sign(signedHash(message)),
  };
}
