/**
 * What a vector account signs: the message of the transaction, which the
 * program recomputes from the instructions sysvar and the signers' nonces.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";

import { sha256 } from "./bytes.js";
import { AdvanceSigner, createAdvanceInstructions } from "./instructions.js";

/**
 * What every signature starts with: a key signs `vector:` and then the
 * message, never the message alone, so a signature made for some other
 * purpose over 32 bytes (a login challenge, say) is not an authorization.
 */
export const SIGNED_PREFIX = new TextEncoder().encode("vector:");

/**
 * What a key signs for `message`: `"vector:" || message`, 39 bytes. Ed25519,
 * Falcon-512 and ML-DSA-44 sign it as is, secp256k1 signs its SHA-256, EIP-191
 * signs it as the `personal_sign` message, and Winternitz and XMSS, which sign
 * 32 bytes, sign its SHA-256 ({@link signedHash}).
 */
export function signed(message: Uint8Array): Uint8Array {
  const signed = new Uint8Array(SIGNED_PREFIX.length + message.length);
  signed.set(SIGNED_PREFIX);
  signed.set(message, SIGNED_PREFIX.length);
  return signed;
}

/** `SHA256("vector:" || message)`: what a scheme that signs 32 bytes signs. */
export function signedHash(message: Uint8Array): Uint8Array {
  return sha256(signed(message));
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
 * The message every signer of one advance signs (after {@link signed}), and
 * the next nonce of each: the SHA-256 of every instruction of the
 * transaction as the instructions sysvar holds them, without the `Verify`s,
 * which carry the signatures, and of the index of the advance; and then,
 * hashed in for each signer in order, its nonce and its next key:
 *
 *     message = SHA256(instructions || advance index)
 *     message = SHA256(message || nonce || 0, or 1 || nextKey)   for each signer
 *
 * Each of `signers` has the `nonce` it signs over: its account's own, or
 * over a nonce account, `signedNonce`. The advance's `validUntil` (the last
 * slot the transaction may land in; without one it never expires) is in the
 * message, so every signature covers the one expiry.
 *
 * The `Verify`s of `signers` and the advance go after `preInstructions`
 * (`createAdvanceInstructions`). A passthrough is one of the pre or
 * post instructions, so the message covers it. `feePayer` only matters when
 * it is also an account of one of the instructions.
 */
export function advanceMessage(
  signers: (AdvanceSigner & { nonce: Uint8Array })[],
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): Uint8Array {
  // The instructions are the same whatever the message and the signatures.
  const unsigned = signers.map((signer) => ({ ...signer, signature: new Uint8Array() }));
  const advance = createAdvanceInstructions(new Uint8Array(32), unsigned, validUntil);
  return transactionMessage(
    [...preInstructions, ...advance, ...postInstructions],
    preInstructions.length + signers.length,
    signers,
    feePayer
  );
}

/**
 * {@link advanceMessage} of a whole transaction: `instructions` as the
 * runtime puts them in the instructions sysvar, with the `advance` at
 * `advanceIndex` and before it the `Verify` of each of `signers`, in order:
 * the nonce each signs over, and its next key if its `Verify` has one.
 *
 * The sysvar is the number of instructions and where each starts (u16 each),
 * which is not hashed, then each instruction: its accounts (their number,
 * then a flags byte and the address of each), its program, and its data
 * behind its length.
 */
export function transactionMessage(
  instructions: TransactionInstruction[],
  advanceIndex: number,
  signers: { nonce: Uint8Array; nextKey?: Uint8Array }[],
  feePayer?: PublicKey
): Uint8Array {
  // A `Verify` lists its accounts read-only, so leaving them out changes no
  // flag.
  const rest = promoteToMessageFlags(instructions, feePayer);
  rest.splice(advanceIndex - signers.length, signers.length);
  const u16 = (value: number) => Uint8Array.of(value & 0xff, value >> 8);
  const transaction = sha256(
    ...rest.flatMap((ix) => [
      u16(ix.keys.length),
      ...ix.keys.flatMap((meta) => [
        Uint8Array.of(Number(meta.isSigner) | (Number(meta.isWritable) << 1)),
        meta.pubkey.toBytes(),
      ]),
      ix.programId.toBytes(),
      u16(ix.data.length),
      ix.data,
    ]),
    u16(advanceIndex)
  );
  // What a `Verify` holds before its signature: 0, or 1 and the next key.
  return signers.reduce(
    (message, { nonce, nextKey = new Uint8Array() }) =>
      sha256(message, nonce, Uint8Array.of(Number(nextKey.length !== 0)), nextKey),
    transaction
  );
}
