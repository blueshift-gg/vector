/**
 * Plain secp256k1 ECDSA, through its verifier program. The identity is the
 * 33-byte compressed public key.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { secp256k1 } from "@noble/curves/secp256k1";

import { Scheme, checkEntry } from "../scheme.js";
import { createInitializeInstruction, createMultiAdvanceInstructions } from "../instructions.js";
import { sha256 } from "../bytes.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";

/** The plain secp256k1 ECDSA verifier program. */
export const SECP256K1_VERIFIER = new PublicKey("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

/** Plain secp256k1 ECDSA. The identity is the 33-byte compressed pubkey. */
export const SECP256K1: Scheme = {
  verifier: SECP256K1_VERIFIER,
  verify(key, entry) {
    checkEntry({ key: 33, signature: 64 }, key, entry);
    // A high-S signature is accepted, as it is on chain.
    return secp256k1.verify(entry.signature, sha256(signedMessage(entry.digest)), key, {
      lowS: false,
    });
  },
};

/** The 33-byte compressed public key (the identity) of a private key. */
export function secp256k1CompressedPubkey(privateKey: Uint8Array): Uint8Array {
  return secp256k1.getPublicKey(privateKey, true);
}

/**
 * Initialize a plain-secp256k1 vector account. `compressedPubkey` is the
 * 33-byte sec1-compressed pubkey.
 */
export function createInitializeSecp256k1(
  payer: PublicKey,
  compressedPubkey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, SECP256K1, compressedPubkey);
}

/**
 * Sign one signer's digest (`signerDigest`) with a plain secp256k1 key: the
 * 64-byte `(r, s)` over the SHA-256 of `"vector:" || digest`. For an advance
 * with several signers.
 */
export function signDigestSecp256k1(privateKey: Uint8Array, digest: Uint8Array): Uint8Array {
  return secp256k1.sign(sha256(signedMessage(digest)), privateKey).toBytes("compact");
}

/**
 * Sign an advance with a plain secp256k1 key: its `Verify`, then the advance, to put
 * together after `preInstructions`. Put any passthrough among
 * `preInstructions` or `postInstructions`, so the signature covers it.
 * @param privateKey 32-byte secp256k1 private key
 * @param validUntil last slot the signature may land in; default never expires
 */
export function signAdvanceInstructionsSecp256k1(
  privateKey: Uint8Array,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const identity = secp256k1CompressedPubkey(privateKey);
  const { message, digest } = advanceVectorDigest(
    SECP256K1,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signDigestSecp256k1(privateKey, digest);
  return createMultiAdvanceInstructions(
    message,
    [{ scheme: SECP256K1, identity, signature }],
    validUntil
  );
}

/**
 * Sign an advance with nothing around it. Landing it only moves the nonce,
 * which cancels everything signed against the old one. Its transaction is
 * these instructions and nothing else.
 */
export function signRevocationInstructionsSecp256k1(
  privateKey: Uint8Array,
  nonce: Uint8Array,
  validUntil?: bigint | number
): TransactionInstruction[] {
  return signAdvanceInstructionsSecp256k1(privateKey, nonce, [], [], undefined, validUntil);
}
