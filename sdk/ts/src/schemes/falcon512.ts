/**
 * Falcon-512, through its verifier program. The key is the 897-byte wire
 * public key, and the identity {@link falcon512Identity} of it.
 *
 * The verifier expects the compressed detached signature, zero-padded to 666
 * bytes: noble's `falcon512`, not `falcon512padded`, which is another format.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { falcon512 as nobleFalcon } from "@noble/post-quantum/falcon.js";

import { Lengths, Scheme, adapterIdentity, adapterScheme } from "../scheme.js";
import {
  adapterSignature,
  createInitializeInstruction,
  createAdvanceInstruction,
} from "../instructions.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";

/** Falcon-512 secret key length (`@noble/post-quantum` encoding). */
export const FALCON_SECRET_KEY_LEN = 1281;

/** The Falcon-512 verifier program. */
export const FALCON512_VERIFIER = new PublicKey("EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ");

const LENGTHS: Lengths = { nextKey: 0, signature: 666 };

/** Falcon-512. The identity is {@link falcon512Identity} of the wire public key. */
// Checked against the programs by `fixtures/program.json`.
export const FALCON512: Scheme = adapterScheme(897, LENGTHS);

/** Falcon-512 keypair: 1281-byte secret + 897-byte wire pubkey. */
export interface Falcon512Keypair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** Generate a Falcon-512 keypair (897-byte wire pubkey, 1281-byte secret). */
export function falcon512Keygen(seed?: Uint8Array): Falcon512Keypair {
  const kp = seed ? nobleFalcon.keygen(seed) : nobleFalcon.keygen();
  return {
    secretKey: Uint8Array.from(kp.secretKey),
    publicKey: Uint8Array.from(kp.publicKey),
  };
}

/** Derive the 897-byte Falcon-512 wire pubkey from a secret key. */
export function falcon512PublicKey(secretKey: Uint8Array): Uint8Array {
  return Uint8Array.from(nobleFalcon.getPublicKey(secretKey));
}

/** The identity of the account of a Falcon-512 key. */
export function falcon512Identity(wirePubkey: Uint8Array): Uint8Array {
  return adapterIdentity(FALCON512_VERIFIER, LENGTHS, wirePubkey);
}

/** Initialize a Falcon-512 vector account, which stores the 897-byte wire pubkey. */
export function createInitializeFalcon512(
  payer: PublicKey,
  wirePubkey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, FALCON512, falcon512Identity(wirePubkey));
}

/**
 * Sign one signer's digest ({@link signerDigest}) with a Falcon-512 keypair:
 * `"vector:" || digest`, zero-padded to the 666 bytes the verifier expects,
 * after the digest. For an advance with several signers.
 */
export function signDigestFalcon512(keypair: Falcon512Keypair, digest: Uint8Array): Uint8Array {
  const detached = Uint8Array.from(nobleFalcon.sign(signedMessage(digest), keypair.secretKey));
  if (detached.length > LENGTHS.signature) {
    throw new Error(
      `Falcon-512 signature ${detached.length} B exceeds wire size ${LENGTHS.signature}`
    );
  }
  // Zero-pad the compressed detached signature to the fixed 666-byte wire
  // format `solana-falcon512` reads (matches PQClean's `CRYPTO_BYTES`).
  const signature = new Uint8Array(LENGTHS.signature);
  signature.set(detached, 0);
  return adapterSignature(digest, signature);
}

/**
 * Sign an advance with a Falcon-512 keypair. The last of `preInstructions`
 * is the account's `Verify`, from `createVerifyInstructions`.
 */
export function signAdvanceInstructionFalcon512(
  keypair: Falcon512Keypair,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction {
  const identity = falcon512Identity(keypair.publicKey);
  const digest = advanceVectorDigest(
    FALCON512,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );

  return createAdvanceInstruction(
    FALCON512,
    identity,
    signDigestFalcon512(keypair, digest),
    validUntil
  );
}
