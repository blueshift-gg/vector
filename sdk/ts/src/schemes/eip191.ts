/**
 * secp256k1 + EIP-191, through its verifier program. The key is the 20-byte
 * Ethereum address, the identity {@link eip191Identity} of it, and what is
 * signed is the digest in a personal-sign envelope.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";

import { Lengths, Scheme, adapterIdentity, adapterScheme } from "../scheme.js";
import {
  adapterSignature,
  createInitializeInstruction,
  createAdvanceInstruction,
} from "../instructions.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";

/** The EIP-191 verifier program. */
export const EIP191_VERIFIER = new PublicKey("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

const LENGTHS: Lengths = { nextKey: 0, signature: 65 };

/** secp256k1 ECDSA in an EIP-191 envelope. The identity is {@link eip191Identity} of the ETH address. */
// Checked against the programs by `fixtures/program.json`.
export const EIP191: Scheme = adapterScheme(20, LENGTHS);

/** The 20-byte Ethereum address of a private key. */
export function eip191EthAddress(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.getPublicKey(privateKey, false); // uncompressed, 65 bytes
  const hash = keccak_256(pubkey.slice(1)); // remove 0x04 prefix
  return hash.slice(12, 32); // last 20 bytes
}

/** The identity of the account of an Ethereum address. */
export function eip191Identity(ethAddress: Uint8Array): Uint8Array {
  return adapterIdentity(EIP191_VERIFIER, LENGTHS, ethAddress);
}

/** Initialize an EIP-191 vector account. `ethAddress` is the 20-byte address. */
export function createInitializeEip191(
  payer: PublicKey,
  ethAddress: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, EIP191, eip191Identity(ethAddress));
}

const EIP191_PREFIX = new TextEncoder().encode(
  "\x19Ethereum Signed Message:\n39"
);

/**
 * `keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || digest)`: what
 * an EIP-191 signer actually signs. A wallet's `personal_sign` over the 39
 * bytes `"vector:" || digest` ({@link signedMessage}) signs exactly this.
 * Exported for signers that take a prehash.
 */
export function eip191EnvelopeHash(digest: Uint8Array): Uint8Array {
  const message = signedMessage(digest);
  const buf = new Uint8Array(EIP191_PREFIX.length + message.length);
  buf.set(EIP191_PREFIX);
  buf.set(message, EIP191_PREFIX.length);
  return keccak_256(buf);
}

/**
 * Sign one signer's digest ({@link signerDigest}) as `personal_sign` of
 * `"vector:" || digest`: `r || s || v`, 65 bytes, after the digest. For an
 * advance with several signers.
 * @param privateKey 32-byte secp256k1 private key
 */
export function signDigestEip191(privateKey: Uint8Array, digest: Uint8Array): Uint8Array {
  const sig = secp256k1.sign(eip191EnvelopeHash(digest), privateKey);
  const sigBytes = new Uint8Array(65);
  sigBytes.set(sig.toCompactRawBytes(), 0); // r || s (64 bytes)
  sigBytes[64] = sig.recovery; // v (1 byte): 0 or 1; the program takes 27 or 28 too
  return adapterSignature(digest, sigBytes);
}

/**
 * Sign the advance digest with an EIP-191 (Ethereum-style) secp256k1 key and
 * return the advance instruction. The account's `Verify`, from
 * `createVerifyInstructions`, goes between `preInstructions` and it.
 * @param privateKey 32-byte secp256k1 private key
 */
export function signAdvanceInstructionEip191(
  privateKey: Uint8Array,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction {
  const identity = eip191Identity(eip191EthAddress(privateKey));
  const digest = advanceVectorDigest(
    EIP191,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );

  return createAdvanceInstruction(
    EIP191,
    identity,
    signDigestEip191(privateKey, digest),
    validUntil
  );
}

/**
 * Sign an advance with nothing around it. Landing it only moves the nonce,
 * which cancels everything signed against the old one. Its transaction is
 * its `Verify` and it, and nothing else.
 */
export function signRevocationInstructionEip191(
  privateKey: Uint8Array,
  nonce: Uint8Array
): TransactionInstruction {
  return signAdvanceInstructionEip191(privateKey, nonce, [], []);
}
