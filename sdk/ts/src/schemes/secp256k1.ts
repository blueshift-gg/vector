/**
 * Plain secp256k1 ECDSA, through its verifier program. The key is the
 * 33-byte compressed public key, and the identity {@link secp256k1Identity}
 * of it.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { secp256k1 } from "@noble/curves/secp256k1";

import { Lengths, Scheme, adapterIdentity, adapterScheme } from "../scheme.js";
import {
  adapterSignature,
  createInitializeInstruction,
  createAdvanceInstruction,
} from "../instructions.js";
import { sha256 } from "../bytes.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";

/** The plain secp256k1 ECDSA verifier program. */
export const SECP256K1_VERIFIER = new PublicKey("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

const LENGTHS: Lengths = { nextKey: 0, signature: 64 };

/** Plain secp256k1 ECDSA. The identity is {@link secp256k1Identity} of the compressed pubkey. */
// Checked against the programs by `fixtures/program.json`.
export const SECP256K1: Scheme = adapterScheme(33, LENGTHS);

/** The 33-byte compressed public key of a private key. */
export function secp256k1CompressedPubkey(privateKey: Uint8Array): Uint8Array {
  return secp256k1.getPublicKey(privateKey, true);
}

/** The identity of the account of a compressed secp256k1 public key. */
export function secp256k1Identity(compressedPubkey: Uint8Array): Uint8Array {
  return adapterIdentity(SECP256K1_VERIFIER, LENGTHS, compressedPubkey);
}

/**
 * Initialize a plain-secp256k1 vector account. `compressedPubkey` is the
 * 33-byte sec1-compressed pubkey.
 */
export function createInitializeSecp256k1(
  payer: PublicKey,
  compressedPubkey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, SECP256K1, secp256k1Identity(compressedPubkey));
}

/**
 * Sign one signer's digest ({@link signerDigest}) with a plain secp256k1
 * key: the 64-byte `(r, s)` over the SHA-256 of `"vector:" || digest`, after
 * the digest. For an advance with several signers.
 */
export function signDigestSecp256k1(privateKey: Uint8Array, digest: Uint8Array): Uint8Array {
  return adapterSignature(
    digest,
    secp256k1.sign(sha256(signedMessage(digest)), privateKey).toBytes("compact")
  );
}

/**
 * Sign an advance with a plain secp256k1 key, over the SHA-256 of `"vector:" ||
 * digest`. The account's `Verify`, from `createVerifyInstructions`, goes
 * between `preInstructions` and it.
 */
export function signAdvanceInstructionSecp256k1(
  privateKey: Uint8Array,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction {
  const identity = secp256k1Identity(secp256k1CompressedPubkey(privateKey));
  const digest = advanceVectorDigest(
    SECP256K1,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );

  return createAdvanceInstruction(
    SECP256K1,
    identity,
    signDigestSecp256k1(privateKey, digest),
    validUntil
  );
}

/**
 * Sign an advance with nothing around it. Landing it only moves the nonce,
 * which cancels everything signed against the old one. Its transaction is
 * its `Verify` and it, and nothing else.
 */
export function signRevocationInstructionSecp256k1(
  privateKey: Uint8Array,
  nonce: Uint8Array
): TransactionInstruction {
  return signAdvanceInstructionSecp256k1(privateKey, nonce, [], []);
}
