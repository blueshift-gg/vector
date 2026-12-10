/**
 * ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
 *
 * The account stores the hash of the public key. The key itself is prepared
 * once into a key account of the verifier ({@link createPrepareMlDsa44}),
 * which every advance then names: the signer's `verifyAccounts`.
 */
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { shake256 } from "@noble/hashes/sha3";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

import { Scheme, checkEntry } from "../scheme.js";
import { createInitializeInstruction, createMultiAdvanceInstructions } from "../instructions.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";

/** ML-DSA-44 secret key length (FIPS 204 Table 2). */
export const MLDSA44_SECRET_KEY_LEN = 2560;
/** ML-DSA-44 public key length. */
export const MLDSA44_PUBLIC_KEY_LEN = 1312;
/** Length of a key account: the prepared key. */
export const MLDSA44_PREPARED_LEN = 20544;

/** The ML-DSA-44 verifier program. */
export const MLDSA44_VERIFIER = new PublicKey("8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x");

/**
 * ML-DSA-44. The identity is {@link mldsa44Identity} of the public key.
 * Offline, its check takes the public key itself, in place of a key account.
 */
export const MLDSA44: Scheme = {
  verifier: MLDSA44_VERIFIER,
  verify(publicKey, entry) {
    checkEntry({ key: MLDSA44_PUBLIC_KEY_LEN, signature: 2420 }, publicKey, entry);
    // The empty context, as on chain.
    return ml_dsa44.verify(entry.signature, signedMessage(entry.digest), publicKey);
  },
};

/** ML-DSA-44 keypair: 2,560-byte secret + 1,312-byte public key. */
export interface MlDsa44Keypair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** Generate an ML-DSA-44 keypair (FIPS 204 Algorithm 1; 32-byte seed). */
export function mldsa44Keygen(seed?: Uint8Array): MlDsa44Keypair {
  const kp = seed ? ml_dsa44.keygen(seed) : ml_dsa44.keygen();
  return {
    secretKey: Uint8Array.from(kp.secretKey),
    publicKey: Uint8Array.from(kp.publicKey),
  };
}

/** Derive the 1,312-byte public key from a secret key. */
export function mldsa44PublicKey(secretKey: Uint8Array): Uint8Array {
  return Uint8Array.from(ml_dsa44.getPublicKey(secretKey));
}

/**
 * The identity of the account of an ML-DSA-44 key: the public key's 64-byte
 * hash (`tr` in FIPS 204).
 */
export function mldsa44Identity(publicKey: Uint8Array): Uint8Array {
  return shake256(publicKey, { dkLen: 64 });
}

/** Initialize an ML-DSA-44 vector account. */
export function createInitializeMlDsa44(
  payer: PublicKey,
  publicKey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, MLDSA44, mldsa44Identity(publicKey));
}

/**
 * Prepare an ML-DSA-44 key into `keyAccount`, a new account: a System
 * `CreateAccount` and the verifier's `Prepare`, for one transaction that
 * `payer` and `keyAccount` sign (a V1 transaction with a 1.4M compute
 * budget: the key alone is 1,312 bytes of instruction data). `lamports` is
 * the rent for {@link MLDSA44_PREPARED_LEN} bytes. Prepare a key once: every
 * account and every advance of that key can name the one key account.
 */
export function createPrepareMlDsa44(
  payer: PublicKey,
  keyAccount: PublicKey,
  lamports: number,
  publicKey: Uint8Array
): TransactionInstruction[] {
  return [
    SystemProgram.createAccount({
      fromPubkey: payer,
      newAccountPubkey: keyAccount,
      lamports,
      space: MLDSA44_PREPARED_LEN,
      programId: MLDSA44_VERIFIER,
    }),
    new TransactionInstruction({
      programId: MLDSA44_VERIFIER,
      keys: [{ pubkey: keyAccount, isSigner: true, isWritable: true }],
      data: publicKey,
    }),
  ];
}

/**
 * Sign one signer's digest (`signerDigest`) with an ML-DSA-44 keypair:
 * `"vector:" || digest`, empty context. For an advance with several signers.
 */
export function signDigestMlDsa44(keypair: MlDsa44Keypair, digest: Uint8Array): Uint8Array {
  return Uint8Array.from(ml_dsa44.sign(signedMessage(digest), keypair.secretKey));
}

/**
 * Sign an advance with an ML-DSA-44 keypair (empty context): its `Verify`, then the advance, to put
 * together after `preInstructions`. Put any passthrough among
 * `preInstructions` or `postInstructions`, so the signature covers it.
 * `keyAccount` holds the key prepared ({@link createPrepareMlDsa44}). The
 * 2,420-byte signature needs a V1 transaction.
 * @param keypair ML-DSA-44 keypair
 * @param validUntil last slot the signature may land in; default never expires
 */
export function signAdvanceInstructionsMlDsa44(
  keypair: MlDsa44Keypair,
  keyAccount: PublicKey,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const identity = mldsa44Identity(keypair.publicKey);
  const digest = advanceVectorDigest(
    MLDSA44,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signDigestMlDsa44(keypair, digest);
  return createMultiAdvanceInstructions(
    [{ scheme: MLDSA44, identity, digest, signature, verifyAccounts: [keyAccount] }],
    validUntil
  );
}
