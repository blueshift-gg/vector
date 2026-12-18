import { PublicKey } from "@solana/web3.js";

import { concatBytes, exactly, view } from "../bytes.js";
import { signedHash, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** Length of an XMSS signature. */
export const XMSS_SIGNATURE_LEN = 1037;

/** Length of an XMSS public key. */
export const XMSS_PUBLIC_KEY_LEN = 41;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum XmssError {
  /** The signature's leaf has signed before. */
  LeafUsed = 0,
}

/** `leaf` as a u32 LE. */
function u32(leaf: number): Uint8Array {
  const bytes = new Uint8Array(4);
  view(bytes).setUint32(0, leaf, true);
  return bytes;
}

/** The XMSS verifier. */
export const XMSS = new PublicKey("xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt");

/**
 * The identity of `publicKey` when `leaf` is the lowest that may sign:
 * `leaf || publicKey`, the leaf a u32 LE. An account is created with leaf 0.
 */
export const xmssIdentity = (publicKey: Uint8Array, leaf: number): Uint8Array =>
  concatBytes(u32(leaf), exactly(XMSS_PUBLIC_KEY_LEN, publicKey, "An XMSS public key"));

/**
 * The signer of the account of `publicKey`. `sign` signs at `leaf`, no lower
 * than the account's lowest: the update is the leaf after it, which the
 * `Advance` stores. A new tree is a `Migrate`.
 *
 * `sign` signs the 32-byte digest it is given. Use a signer that records each
 * leaf as used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-xmss/signer`, and never a copy of its key file. The
 * signature spends its leaf even if the transaction never lands: send the
 * same one again, or sign at a higher leaf, and never sign another digest with
 * that leaf.
 */
export function xmssSigner(publicKey: Uint8Array, leaf: number, sign: SignBytes): VectorSigner {
  return vectorSigner({
    verifier: XMSS,
    identity: xmssIdentity(publicKey, 0),
    signatureLength: XMSS_SIGNATURE_LEN,
    mutableLength: 4,
    update: u32(leaf + 1),
    sign: async (digest) => sign(signedHash(digest)),
  });
}
