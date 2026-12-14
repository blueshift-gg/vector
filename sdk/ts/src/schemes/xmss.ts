import { PublicKey } from "@solana/web3.js";

import { concatBytes, exactly, fits, view } from "../bytes.js";
import { signedHash, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** Length of an XMSS signature. */
export const XMSS_SIGNATURE_LEN = 1037;

/** Length of an XMSS public key. */
export const XMSS_PUBLIC_KEY_LEN = 41;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum XmssError {
  /** The signature's leaf has signed before. */
  LeafUsed = 0,
  /** The tree's last leaf signed, and the key was not replaced. */
  TreeExhausted = 1,
}

/** The XMSS verifier. */
export const XMSS = new PublicKey("xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt");

/**
 * What an XMSS account stores: `publicKey`, and `nextLeaf`, the lowest leaf
 * of it that may sign next. An advance signed with leaf `n` carries the same
 * key with `n + 1`, or another key with 0.
 */
export function xmssNextKey(publicKey: Uint8Array, nextLeaf: number): Uint8Array {
  const leaf = new Uint8Array(4);
  view(leaf).setUint32(0, Number(fits(32, nextLeaf, "nextLeaf")), true);
  return concatBytes(exactly(XMSS_PUBLIC_KEY_LEN, publicKey, "An XMSS public key"), leaf);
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
 * again, and never sign another digest with that leaf.
 */
export function xmssSigner(
  firstKey: Uint8Array,
  nextKey: Uint8Array,
  sign: SignBytes
): VectorSigner {
  return vectorSigner({
    verifier: XMSS,
    signatureLength: XMSS_SIGNATURE_LEN,
    // The first key, with every leaf unused.
    identity: xmssNextKey(firstKey, 0),
    nextKey: exactly(XMSS_PUBLIC_KEY_LEN + 4, nextKey, "The next XMSS key and leaf"),
    sign: (digest) => sign(signedHash(digest)),
  });
}
