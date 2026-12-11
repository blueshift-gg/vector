/**
 * ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
 *
 * The account is the public key's. It also stores the key expanded, which
 * the verifier adds as the account is created
 * ({@link createInitializeMlDsa44}): {@link MLDSA44_IDENTITY_LEN} bytes in
 * all.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

import {
  createAdvanceInstructions,
  createInitializeInstruction,
  MAX_PERMITTED_DATA_INCREASE,
} from "../instructions.js";
import { advanceMessage, signed } from "../message.js";
import { VECTOR_HEADER_LEN } from "../scheme.js";

/** ML-DSA-44 public key length. */
export const MLDSA44_PUBLIC_KEY_LEN = 1312;
/** Length of what the account stores: the public key and its expansion. */
export const MLDSA44_IDENTITY_LEN = 21856;
/** Length of a signature. */
export const MLDSA44_SIGNATURE_LEN = 2420;

/** ML-DSA-44. The identity is the public key. */
export const MLDSA44 = new PublicKey("8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x");

/** The most a verifier adds to an identity in one answer. */
const EXPAND_LEN = 1024;

// ── Keys and signing ─────────────────────────────────────────────────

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

/**
 * Initialize an ML-DSA-44 vector account: `initialize` with the public key,
 * then again without, as many times as the account takes to hold the key
 * expanded. For one transaction, of about 1.2M compute units; anyone can
 * send the later ones, in any transaction.
 */
export function createInitializeMlDsa44(
  payer: PublicKey,
  publicKey: Uint8Array
): TransactionInstruction[] {
  if (publicKey.length !== MLDSA44_PUBLIC_KEY_LEN) {
    throw new Error(`ML-DSA-44 public key must be ${MLDSA44_PUBLIC_KEY_LEN} bytes`);
  }
  const first = createInitializeInstruction(payer, MLDSA44, publicKey);
  const later = new TransactionInstruction({ ...first, data: first.data.subarray(0, 1) });

  // `Initialize` appends what the verifier returns, a whole `EXPAND_LEN`
  // at a time, while the account can still grow by one, and an account
  // grows by `MAX_PERMITTED_DATA_INCREASE` bytes an instruction.
  const whole = VECTOR_HEADER_LEN + MLDSA44_IDENTITY_LEN;
  let len = VECTOR_HEADER_LEN + MLDSA44_PUBLIC_KEY_LEN;
  let limit = MAX_PERMITTED_DATA_INCREASE;
  const instructions = [first];
  for (;;) {
    while (len + EXPAND_LEN <= limit) {
      if (len === whole) return instructions;
      len = Math.min(whole, len + EXPAND_LEN);
    }
    limit = len + MAX_PERMITTED_DATA_INCREASE;
    instructions.push(later);
  }
}

/**
 * Sign an advance's message (`advanceMessage`) with an ML-DSA-44 keypair:
 * `"vector:" || message`, empty context. For an advance with several signers.
 */
export function signMessageMlDsa44(keypair: MlDsa44Keypair, message: Uint8Array): Uint8Array {
  return Uint8Array.from(ml_dsa44.sign(signed(message), keypair.secretKey));
}

/**
 * Sign an advance with an ML-DSA-44 keypair (empty context): its `Verify`, then the advance, to put
 * together after `preInstructions`. Put any passthrough among
 * `preInstructions` or `postInstructions`, so the signature covers it. The
 * 2,420-byte signature needs a V1 transaction.
 * @param keypair ML-DSA-44 keypair
 * @param validUntil last slot the signature may land in; default never expires
 */
export function signAdvanceInstructionsMlDsa44(
  keypair: MlDsa44Keypair,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const identity = keypair.publicKey;
  const message = advanceMessage(
    [{ scheme: MLDSA44, identity, nonce }],
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signMessageMlDsa44(keypair, message);
  return createAdvanceInstructions(
    message,
    [{ scheme: MLDSA44, identity, signature }],
    validUntil
  );
}
