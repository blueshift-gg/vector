/**
 * MAYO-2 (NIST Round 3). The identity is the 2,928-byte compact public key;
 * a signature is 239 bytes. Signs and verifies with `@blueshift-gg/mayo2`.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import * as mayo from "@blueshift-gg/mayo2";

import { Scheme } from "../scheme.js";
import {
  createInitializeInstructions,
  createAdvanceInstruction,
} from "../instructions.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";

/** MAYO-2 secret key length: the 24-byte seed it expands from. */
export const MAYO2_SECRET_KEY_LEN = 24;

/**
 * MAYO-2 — the identity is the compact public key (2,928 bytes); the
 * account also stores 4 bytes of padding and its prepared form (119,712
 * bytes).
 */
// Checked against the program by `fixtures/program.json`.
export const MAYO2: Scheme = {
  id: 8,
  signatureLen: 239,
  identityLen: 2928,
  storedIdentityLen: 2928 + 4 + 119712,
  nextKeyLen: 0,
};

/** `initialize` instructions per registration transaction (compute bound). */
export const MAYO2_INITIALIZE_PER_TRANSACTION = 2;

/** MAYO-2 keypair: 24-byte secret seed + 2,928-byte compact public key. */
export interface Mayo2Keypair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** Generate a MAYO-2 keypair, from a 24-byte seed or a random one. */
export function mayo2Keygen(seed?: Uint8Array): Mayo2Keypair {
  const kp = mayo.keygen(seed);
  return {
    secretKey: Uint8Array.from(kp.secretKey),
    publicKey: Uint8Array.from(kp.publicKey),
  };
}

/**
 * Create a MAYO-2 account: twelve `initialize` instructions, grouped into
 * the six transactions to send in order, each with a 1.4M compute budget
 * (V1 transactions: the first carries the 2,930-byte key). The program
 * expands the key as the account grows, about 6.9M compute units in all;
 * the account signs once the last transaction lands. A transaction that
 * fails can be sent again.
 */
export function createInitializeMayo2(
  payer: PublicKey,
  publicKey: Uint8Array
): TransactionInstruction[][] {
  const all = createInitializeInstructions(payer, MAYO2, publicKey);
  const transactions: TransactionInstruction[][] = [];
  for (let i = 0; i < all.length; i += MAYO2_INITIALIZE_PER_TRANSACTION) {
    transactions.push(all.slice(i, i + MAYO2_INITIALIZE_PER_TRANSACTION));
  }
  return transactions;
}

/**
 * Sign one signer's digest ({@link signerDigest}) with a MAYO-2 keypair:
 * `"vector:" || digest`. For an advance with several signers.
 */
export function signDigestMayo2(keypair: Mayo2Keypair, digest: Uint8Array): Uint8Array {
  return Uint8Array.from(mayo.sign(keypair.secretKey, signedMessage(digest)));
}

/**
 * Sign the advance digest with a MAYO-2 keypair and return a
 * ready-to-submit advance instruction.
 */
export function signAdvanceInstructionMayo2(
  keypair: Mayo2Keypair,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction {
  const identity = keypair.publicKey;
  const digest = advanceVectorDigest(
    MAYO2,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  return createAdvanceInstruction(
    MAYO2,
    identity,
    signDigestMayo2(keypair, digest),
    validUntil
  );
}
