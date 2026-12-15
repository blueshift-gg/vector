import { PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY } from "@solana/web3.js";

import { concatBytes, exactly, sha256, view } from "../bytes.js";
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
 * `SHA-256(publicKey || leaf)`, the leaf a u32 LE. An account is created with
 * leaf 0.
 */
export const xmssIdentity = (publicKey: Uint8Array, leaf: number): Uint8Array =>
  sha256(exactly(XMSS_PUBLIC_KEY_LEN, publicKey, "An XMSS public key"), u32(leaf));

/**
 * The signer of the account of `publicKey`, whose lowest leaf that may sign
 * is `lowest`. `sign` signs at `leaf`, no lower: the digest covers the
 * identity of the leaf after it, which the `Advance` stores. A new tree is a
 * `Migrate`.
 *
 * `sign` signs the 32-byte digest it is given. Use a signer that records each
 * leaf as used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-xmss/signer`, and never a copy of its key file. The
 * signature spends its leaf even if the transaction never lands: send the
 * same one again, or sign at a higher leaf, and never sign another digest with
 * that leaf.
 */
export function xmssSigner(
  publicKey: Uint8Array,
  lowest: number,
  leaf: number,
  sign: SignBytes
): VectorSigner {
  const key = exactly(XMSS_PUBLIC_KEY_LEN, publicKey, "An XMSS public key");
  return vectorSigner({
    verifier: XMSS,
    identity: xmssIdentity(key, 0),
    // `Verify` data: the key, the lowest leaf that may sign, the signature.
    signatureLength: XMSS_PUBLIC_KEY_LEN + 4 + XMSS_SIGNATURE_LEN,
    next: xmssIdentity(key, leaf + 1),
    accounts: [SYSVAR_INSTRUCTIONS_PUBKEY],
    sign: async (digest) => concatBytes(key, u32(lowest), await sign(signedHash(digest))),
  });
}
