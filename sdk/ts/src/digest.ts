/**
 * What a vector account signs: a digest of the transaction, which the program
 * recomputes from the instructions sysvar.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";

import { NEVER_EXPIRES, sha256, writeU16LE } from "./bytes.js";
import { Scheme, findVectorPda } from "./scheme.js";
import { AdvanceSigner, createAdvanceInstruction, constructInstructionsData } from "./instructions.js";

export { NEVER_EXPIRES };

/**
 * What every signature starts with: a key signs `vector:` and then the
 * digest, never the digest alone, so a signature made for some other purpose
 * over 32 bytes (a login challenge, say) is not an authorization.
 */
export const SIGNED_PREFIX = new TextEncoder().encode("vector:");

/**
 * What a key signs for `digest`: `"vector:" || digest`, 39 bytes. Ed25519,
 * Falcon-512 and ML-DSA-44 sign it as is, secp256k1 signs its SHA-256, EIP-191
 * signs it as the `personal_sign` message, and Winternitz and XMSS, which sign
 * 32 bytes, sign its SHA-256 ({@link signedDigest}).
 */
export function signedMessage(digest: Uint8Array): Uint8Array {
  const message = new Uint8Array(SIGNED_PREFIX.length + digest.length);
  message.set(SIGNED_PREFIX);
  message.set(digest, SIGNED_PREFIX.length);
  return message;
}

/** `SHA256("vector:" || digest)`: what a scheme that signs 32 bytes signs. */
export function signedDigest(digest: Uint8Array): Uint8Array {
  return sha256(signedMessage(digest));
}

/**
 * Promote instruction-level account flags to message-level flags, matching
 * what the Solana runtime writes into the instructions sysvar.
 */
function promoteToMessageFlags(
  instructions: TransactionInstruction[],
  feePayer?: PublicKey
): TransactionInstruction[] {
  const flagMap = new Map<string, { isSigner: boolean; isWritable: boolean }>();

  if (feePayer) {
    flagMap.set(feePayer.toBase58(), { isSigner: true, isWritable: true });
  }

  for (const ix of instructions) {
    for (const meta of ix.keys) {
      const key = meta.pubkey.toBase58();
      const existing = flagMap.get(key);
      if (existing) {
        existing.isSigner = existing.isSigner || meta.isSigner;
        existing.isWritable = existing.isWritable || meta.isWritable;
      } else {
        flagMap.set(key, {
          isSigner: meta.isSigner,
          isWritable: meta.isWritable,
        });
      }
    }
  }

  return instructions.map(
    (ix) =>
      new TransactionInstruction({
        programId: ix.programId,
        keys: ix.keys.map((meta) => {
          const promoted = flagMap.get(meta.pubkey.toBase58())!;
          return {
            pubkey: meta.pubkey,
            isSigner: promoted.isSigner,
            isWritable: promoted.isWritable,
          };
        }),
        data: ix.data,
      })
  );
}

/**
 * The message every signer of one advance approves: the SHA-256 of every
 * instruction of the transaction as the instructions sysvar holds them,
 * without the `Verify`s, which carry the signatures, and then the index of
 * the advance. The advance's `validUntil` (the last slot the transaction may
 * land in; default never expires) is in it, so every signature covers the
 * one expiry.
 *
 * The `Verify`s of `signers` and the advance go after `preInstructions`
 * (`createMultiAdvanceInstructions`). A passthrough is one of the pre or
 * post instructions, so the message covers it. `feePayer` only matters when
 * it is also an account of one of the instructions.
 */
export function advanceMessage(
  signers: AdvanceSigner[],
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): Uint8Array {
  // A `Verify` lists its accounts read-only, so leaving them out changes no
  // flag.
  const signed = promoteToMessageFlags(
    [...preInstructions, createAdvanceInstruction(signers, validUntil), ...postInstructions],
    feePayer
  );
  return messageOf(signed, preInstructions.length + signers.length);
}

/**
 * {@link advanceMessage} of a whole transaction: `instructions` as the
 * runtime puts them in the instructions sysvar, with the `advance` at
 * `advanceIndex` and the `Verify`s of its `signers` signers right before it.
 */
export function transactionMessage(
  instructions: TransactionInstruction[],
  advanceIndex: number,
  signers: number,
  feePayer?: PublicKey
): Uint8Array {
  const signed = promoteToMessageFlags(instructions, feePayer);
  signed.splice(advanceIndex - signers, signers);
  return messageOf(signed, advanceIndex);
}

/**
 * The sysvar is the number of instructions and where each starts (u16
 * each), the instructions, and the index of the executing one (u16): hash
 * the `signed` instructions, then `advanceIndex`.
 */
function messageOf(signed: TransactionInstruction[], advanceIndex: number): Uint8Array {
  const buffer = constructInstructionsData(signed);
  const index = new Uint8Array(2);
  writeU16LE(index, advanceIndex, 0);
  return sha256(buffer.subarray(2 + 2 * signed.length, buffer.length - 2), index);
}

/**
 * What one signer's key signs (after {@link signedMessage}), and the
 * account's next nonce: `SHA256(message || nonce || vector || nextKey)`, with
 * `message` from {@link advanceMessage} (which covers the expiry), `nonce` the
 * one it signs over (for a nonce account, {@link signedNonce}), `vector` the
 * signer's account address and `nextKey` its {@link AdvanceSigner} `nextKey`.
 */
export function signerDigest(
  message: Uint8Array,
  nonce: Uint8Array,
  vector: PublicKey,
  { nextKey = new Uint8Array() }: { nextKey?: Uint8Array } = {}
): Uint8Array {
  return sha256(message, nonce, vector.toBytes(), nextKey);
}

/** A message, and one signer's digest of it. */
export type MessageDigest = { message: Uint8Array; digest: Uint8Array };

/**
 * The {@link advanceMessage} of an advance with one signer, whose key never
 * changes, and its {@link signerDigest}: the message goes in the
 * instructions, and the key signs the digest.
 */
export function advanceVectorDigest(
  scheme: Scheme,
  nonce: Uint8Array,
  identity: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): MessageDigest {
  return rotatingAdvanceVectorDigest(
    scheme,
    nonce,
    identity,
    new Uint8Array(),
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
}

/**
 * {@link advanceVectorDigest} for Winternitz and XMSS, whose key rotates.
 * `nextKey` is what the account stores next: for Winternitz the next key,
 * which must change every time; for XMSS `xmssNextKey`, whose key may stay
 * until its tree runs out. `identity` stays the first key's.
 */
export function rotatingAdvanceVectorDigest(
  scheme: Scheme,
  nonce: Uint8Array,
  identity: Uint8Array,
  nextKey: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): MessageDigest {
  const message = advanceMessage(
    [{ scheme, identity, nextKey }],
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const digest = signerDigest(message, nonce, findVectorPda(scheme, identity)[0], { nextKey });
  return { message, digest };
}

/**
 * The message and digest of an advance with nothing around it. Landing that advance only
 * moves the nonce, which cancels everything signed against the old one. It
 * and its `Verify` are the only instructions of their transaction.
 */
export function revocationDigest(
  scheme: Scheme,
  nonce: Uint8Array,
  identity: Uint8Array,
  validUntil?: bigint | number
): MessageDigest {
  return advanceVectorDigest(scheme, nonce, identity, [], [], undefined, validUntil);
}
