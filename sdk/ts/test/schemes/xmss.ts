import { PublicKey } from "@solana/web3.js";

import { concatBytes, exactly, view } from "../../src/bytes.js";
import { signedHash, verifierKey, type Key } from "../../src/key.js";

/** Length of an XMSS signature. */
export const XMSS_SIGNATURE_LEN = 1037;

/** How many leaves a key has: each signs once, in order. */
export const XMSS_LEAVES = 256;

/** Length of an XMSS public key. */
export const XMSS_PUBLIC_KEY_LEN = 41;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum XmssError {
  /** The signature's leaf has signed before. */
  LeafUsed = 0x100,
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
 * The key and the lowest leaf that may sign of an account's identity
 * (`VectorAccount.identity`): the inverse of {@link xmssIdentity}.
 */
export function parseXmssIdentity(identity: Uint8Array): { publicKey: Uint8Array; leaf: number } {
  exactly(4 + XMSS_PUBLIC_KEY_LEN, identity, "An XMSS identity");
  return { publicKey: identity.slice(4), leaf: view(identity).getUint32(0, true) };
}

/**
 * A 41-byte public key, of a tree of one-time leaves. Each signature names
 * its leaf, no lower than the account's lowest: `account.at(nonce, { leaf })`.
 * The `Advance` stores the leaf after it. A new tree is a `Migrate`.
 *
 * Its private key signs the 32-byte message at that leaf. Use a signer that
 * records each leaf as used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-xmss/signer`, and never a copy of its key file. The
 * signature spends its leaf even if the transaction never lands: send the
 * same one again, or sign at a higher leaf, and never sign another digest with
 * that leaf.
 */
export function xmss(publicKey: Uint8Array): Key<{ leaf: number }> {
  return verifierKey({
    verifier: XMSS,
    identity: xmssIdentity(publicKey, 0),
    signatureLength: XMSS_SIGNATURE_LEN,
    stateLength: 4,
    update: ({ leaf }) => {
      if (!Number.isInteger(leaf) || leaf < 0 || leaf >= XMSS_LEAVES) {
        throw new Error(`Leaf ${leaf} is not one that can sign`);
      }
      return u32(leaf + 1);
    },
    message: signedHash,
    // A signature starts with its leaf, a u32 BE: the update is the one after it.
    encode: (update, signature) => {
      if (signature.length >= 4 && view(signature).getUint32(0) + 1 !== view(update).getUint32(0, true)) {
        throw new Error("The signature is at another leaf than the approval names");
      }
      return signature;
    },
  });
}
