/**
 * What a vector account signs: a digest of the transaction, which the program
 * recomputes from the instructions sysvar.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";

import { sha256 } from "./bytes.js";
import { findVectorPda } from "./scheme.js";
import { AdvanceSigner, createAdvanceInstructions } from "./instructions.js";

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
 * land in; without one it never expires) is in it, so every signature covers
 * the one expiry.
 *
 * The `Verify`s of `signers` and the advance go after `preInstructions`
 * (`createAdvanceInstructions`). A passthrough is one of the pre or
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
  // The advance is the same whatever the message and the signatures. A
  // `Verify` lists its accounts read-only, so leaving them out changes no
  // flag.
  const unsigned = signers.map((signer) => ({ ...signer, signature: new Uint8Array() }));
  const advance = createAdvanceInstructions(new Uint8Array(32), unsigned, validUntil).at(-1)!;
  const signed = promoteToMessageFlags([...preInstructions, advance, ...postInstructions], feePayer);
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
 * Hash the `signed` instructions as the instructions sysvar holds them, then
 * `advanceIndex`. The sysvar is the number of instructions and where each
 * starts (u16 each), which is not hashed, then each instruction: its
 * accounts (their number, then a flags byte and the address of each), its
 * program, and its data behind its length.
 */
function messageOf(signed: TransactionInstruction[], advanceIndex: number): Uint8Array {
  const u16 = (value: number) => Uint8Array.of(value & 0xff, value >> 8);
  return sha256(
    ...signed.flatMap((ix) => [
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

/**
 * The {@link advanceMessage} of an advance with one signer, and its
 * {@link signerDigest}: the message goes in the instructions, and the key
 * signs the digest. `nonce` is the one it signs over.
 */
export function advanceVectorDigest(
  signer: AdvanceSigner,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): { message: Uint8Array; digest: Uint8Array } {
  const message = advanceMessage([signer], preInstructions, postInstructions, feePayer, validUntil);
  const vector = findVectorPda(signer.scheme, signer.identity)[0];
  return { message, digest: signerDigest(message, nonce, vector, signer) };
}
