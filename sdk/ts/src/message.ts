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
 * The message every signer of one advance signs (after {@link signed}), and
 * the next nonce of each: the SHA-256 of every instruction of the
 * transaction as the instructions sysvar holds them, without the `Verify`s,
 * which carry the signatures, and of the index of the advance; and then,
 * hashed in for each signer in order, its nonce and its next key:
 *
 *     message = SHA256(instructions || advance index)
 *     message = SHA256(message || nonce || 0, or 1 || nextKey)   for each signer
 *
 * In the sysvar an instruction is its accounts (their number, then a flags
 * byte and the address of each), its program, and its data behind its
 * length.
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
  // The advance is the same whatever the message and the signatures. A
  // `Verify` lists its accounts read-only, so leaving it out changes no flag.
  const unsigned = signers.map((signer) => ({ ...signer, signature: new Uint8Array() }));
  const advance = createAdvanceInstructions(new Uint8Array(32), unsigned, validUntil).at(-1)!;
  const instructions = [...preInstructions, advance, ...postInstructions];

  // The runtime writes each account's flags as the whole transaction has
  // them: signer (1) or writable (2) if any instruction says so, and the fee
  // payer always both.
  const flags = new Map<string, number>();
  if (feePayer) flags.set(feePayer.toBase58(), 3);
  for (const { pubkey, isSigner, isWritable } of instructions.flatMap((ix) => ix.keys)) {
    const key = pubkey.toBase58();
    flags.set(key, (flags.get(key) ?? 0) | Number(isSigner) | (Number(isWritable) << 1));
  }
  const u16 = (value: number) => Uint8Array.of(value & 0xff, value >> 8);
  const transaction = sha256(
    ...instructions.flatMap((ix) => [
      u16(ix.keys.length),
      ...ix.keys.flatMap(({ pubkey }) => [Uint8Array.of(flags.get(pubkey.toBase58())!), pubkey.toBytes()]),
      ix.programId.toBytes(),
      u16(ix.data.length),
      ix.data,
    ]),
    u16(preInstructions.length + signers.length)
  );
  // What a `Verify` holds before its signature: 0, or 1 and the next key.
  return signers.reduce(
    (message, { nonce, nextKey = new Uint8Array() }) =>
      sha256(message, nonce, Uint8Array.of(Number(nextKey.length !== 0)), nextKey),
    transaction
  );
}

/**
 * Sign an advance with one key: its `Verify`, then the advance, to put
 * together after `preInstructions`. `sign` signs the advance's message as
 * the signer's verifier checks it: `signMessageEd25519` and the like, bound to a
 * key, or the caller's own signer. Put any passthrough among
 * `preInstructions` or `postInstructions`, so the signature covers it.
 * `validUntil` is the last slot it may land in; without one it never expires.
 *
 * For several signers, sign their one {@link advanceMessage} and build the
 * advance with `createAdvanceInstructions`.
 */
export function signAdvanceInstructions(
  signer: AdvanceSigner & { nonce: Uint8Array },
  sign: (message: Uint8Array) => Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const message = advanceMessage([signer], preInstructions, postInstructions, feePayer, validUntil);
  return createAdvanceInstructions(message, [{ ...signer, signature: sign(message) }], validUntil);
}
