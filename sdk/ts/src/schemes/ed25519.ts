/** Ed25519, through its verifier program. The identity is the 32-byte public key. */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { ed25519 } from "@noble/curves/ed25519";

import { Scheme, checkEntry } from "../scheme.js";
import { createInitializeInstruction, createAdvanceInstructions } from "../instructions.js";
import { advanceMessage, signed } from "../message.js";

/** The Ed25519 verifier program. */
export const ED25519_VERIFIER = new PublicKey("7x4nUXXKCHCfg6zCM2eHXcBYFVs7kJWkWqVX5EAR3sNf");

/** Ed25519. The identity is the 32-byte public key. */
export const ED25519: Scheme = {
  verifier: ED25519_VERIFIER,
  verify(key, entry) {
    checkEntry({ key: 32, signature: 64 }, key, entry);
    return ed25519.verify(entry.signature, signed(entry.message), key);
  },
};

/** Ed25519 identity (32-byte public key) for a private key seed. */
export function ed25519Identity(signingKey: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(signingKey);
}

/** Initialize an Ed25519 vector account. `pubkey` is the 32-byte public key. */
export function createInitializeEd25519(
  payer: PublicKey,
  pubkey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, ED25519, pubkey);
}

/**
 * Sign an advance's message (`advanceMessage`): `"vector:" || message`, with an
 * Ed25519 key. For an advance with several signers.
 * @param signingKey 32-byte Ed25519 private key seed
 */
export function signMessageEd25519(signingKey: Uint8Array, message: Uint8Array): Uint8Array {
  return ed25519.sign(signed(message), signingKey);
}

/**
 * Sign an advance with an Ed25519 key: its `Verify`, then the advance, to put
 * together after `preInstructions`. Put any passthrough among
 * `preInstructions` or `postInstructions`, so the signature covers it.
 * @param signingKey 32-byte Ed25519 private key seed
 * @param validUntil last slot the signature may land in; default never expires
 */
export function signAdvanceInstructionsEd25519(
  signingKey: Uint8Array,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const identity = ed25519Identity(signingKey);
  const message = advanceMessage(
    [{ scheme: ED25519, identity, nonce }],
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signMessageEd25519(signingKey, message);
  return createAdvanceInstructions(
    message,
    [{ scheme: ED25519, identity, signature }],
    validUntil
  );
}
