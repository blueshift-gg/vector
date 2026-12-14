/**
 * A transaction that vector accounts sign.
 *
 * In order: any instructions before, a `Verify` for each signer, the
 * `Advance`, a `Passthrough` of what the accounts do, any instructions after.
 * Every key signs all of it, as one 32-byte message:
 *
 *     message = SHA256(instructions || advance index)
 *     message = SHA256(message || nonce || 0, or 1 || nextKey)   for each signer
 *
 * The instructions are as the instructions sysvar holds them, without the
 * `Verify`s, which carry the signatures. The message becomes the next nonce of
 * every signer.
 */
import { PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY, TransactionInstruction } from "@solana/web3.js";

import { PROGRAM_ID, VectorInstruction } from "./account.js";
import { concatBytes, exactly, fits, isZero, sha256, view } from "./bytes.js";
import type { VectorSigner } from "./signer.js";

/** Most accounts that sign the instructions: the runtime's limit on signers of one call. */
export const MAX_PASSTHROUGH_SIGNERS = 16;

/** Most accounts of one instruction that the accounts run. */
const MAX_ACCOUNTS = 64;

/** One signer of a transaction, and the nonce it signs at. */
export interface Approval {
  signer: VectorSigner;
  /** The vector account's own nonce. */
  nonce: Uint8Array;
  /** The nonce account it signs over instead, if any. */
  nonceAccount?: { address: PublicKey; nonce: Uint8Array };
}

export interface ExecuteParams {
  signers: Approval[];
  /** Who pays for the transaction. Anyone can. */
  feePayer: PublicKey;
  /** What to run as the signers' accounts. With none, this only moves their nonces. */
  instructions: TransactionInstruction[];
  /** Instructions before the signatures, that no vector account signs. */
  before?: TransactionInstruction[];
  /** Instructions after the accounts have acted, that none of them signs. */
  after?: TransactionInstruction[];
  /**
   * The last slot the transaction may land in. Without one it never expires:
   * a transaction that fails can then be sent again by anyone.
   */
  validUntil?: bigint | number;
}

/** A transaction that waits for its signatures. */
export interface Prepared {
  /**
   * What every key signs (`VectorSigner.sign`), and the nonce of every signer
   * once the transaction lands.
   */
  message: Uint8Array;
  /**
   * The transaction's instructions, in the order they were signed: send them
   * as they are. `signatures` are the signers', in their order.
   */
  finish(signatures: Uint8Array[]): TransactionInstruction[];
}

export interface Executed {
  /** All of the transaction's instructions, in the order they were signed. Send them as they are. */
  instructions: TransactionInstruction[];
  /** The nonce of every signer once it lands, to sign the next transaction at. */
  nextNonce: Uint8Array;
}

/**
 * Run `instructions` as the accounts of `signers`. Every key signs the whole
 * transaction.
 *
 * An account signs each instruction that has its address, or its system
 * address, as a signer. With no instructions this only moves the nonces,
 * which cancels what was signed at them.
 *
 * Nothing is signed unless all of it checks out. Keys that rotate sign last,
 * so none is spent on a transaction that another signer then refuses.
 */
export async function execute(params: ExecuteParams): Promise<Executed> {
  const { message, finish } = prepare(params);
  const signatures: Uint8Array[] = [];
  for (const rotates of [false, true]) {
    for (const [i, { signer }] of params.signers.entries()) {
      if (signer.nextKey.length > 0 === rotates) signatures[i] = await signer.sign(message);
    }
  }
  return { instructions: finish(signatures), nextNonce: message };
}

/**
 * {@link execute} without the signing, for keys that are not all here.
 * Everyone prepares the same transaction, and signs its message; whoever has
 * all the signatures finishes it. A key that is elsewhere is a signer whose
 * `sign` is never called.
 */
export function prepare(params: ExecuteParams): Prepared {
  const { signers, feePayer, instructions, before = [], after = [] } = params;
  if (signers.length === 0) throw new Error("A transaction needs at least one signer");
  const listed = new Set<string>();
  for (const { signer, nonce, nonceAccount } of signers) {
    const address = signer.address.toBase58();
    if (listed.has(address)) throw new Error(`${address} is listed twice: it signs a transaction once`);
    listed.add(address);
    for (const value of [nonce, nonceAccount?.nonce ?? nonce]) {
      if (isZero(exactly(32, value, "A nonce"))) {
        throw new Error(`${address} has no nonce: an account is not finished`);
      }
    }
  }
  const validUntil = fits(64, params.validUntil ?? 2n ** 64n - 1n, "validUntil");

  // The advance: each vector account and its nonce account, if it signs over
  // one, and then the sysvar. Its data is the expiry, `u64::MAX` for none.
  const advance = new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      ...signers
        .flatMap(({ signer, nonceAccount }) => [signer.address, nonceAccount?.address ?? []].flat())
        .map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })),
      readonly(SYSVAR_INSTRUCTIONS_PUBKEY),
    ],
    data: new Uint8Array(9),
  });
  advance.data[0] = VectorInstruction.Advance;
  view(advance.data).setBigUint64(1, validUntil, true);
  const rest = [
    advance,
    ...(instructions.length > 0 ? [passthrough(signers, instructions)] : []),
    ...after,
  ];

  // A `Verify` lists its accounts read-only, so leaving them out changes no
  // flag. The runtime writes each account's flags as the whole transaction has
  // them: signer (1) or writable (2) if any instruction says so, and the fee
  // payer always both.
  const hashed = [...before, ...rest];
  const flags = new Map([[feePayer.toBase58(), 3]]);
  for (const { pubkey, isSigner, isWritable } of hashed.flatMap((ix) => ix.keys)) {
    const key = pubkey.toBase58();
    flags.set(key, (flags.get(key) ?? 0) | Number(isSigner) | (Number(isWritable) << 1));
  }
  // In the sysvar an instruction is its accounts (their number, then the flags
  // and the address of each), its program, and its data behind its length.
  const transaction = sha256(
    ...hashed.flatMap((ix) => [
      u16(ix.keys.length),
      ...ix.keys.flatMap(({ pubkey }) => [
        Uint8Array.of(flags.get(pubkey.toBase58())!),
        pubkey.toBytes(),
      ]),
      ix.programId.toBytes(),
      u16(ix.data.length),
      ix.data,
    ]),
    u16(before.length + signers.length)
  );

  // What a `Verify` holds before its signature: whether a next key follows,
  // and that key.
  const unsigned = signers.map(({ signer: { nextKey } }) =>
    concatBytes(Uint8Array.of(Number(nextKey.length > 0)), nextKey)
  );
  const message = signers.reduce((message, { nonce, nonceAccount }, i) => {
    // Over a nonce account, a key signs its nonce and the vector's own, so
    // moving the vector's cancels what was signed over any of them.
    const over = nonceAccount ? sha256(nonceAccount.nonce, nonce) : nonce;
    return sha256(message, over, unsigned[i]);
  }, transaction);

  return {
    message,
    finish(signatures) {
      if (signatures.length !== signers.length) {
        throw new Error("A transaction needs one signature of each signer");
      }
      // The message is an address, with no account there: every `Verify` names
      // it, and the transaction holds it once.
      const verifies = signers.map(
        ({ signer }, i) =>
          new TransactionInstruction({
            programId: signer.verifier,
            keys: [readonly(signer.address), readonly(new PublicKey(message))],
            data: concatBytes(unsigned[i], signatures[i]),
          })
      );
      return [...before, ...verifies, ...rest];
    },
  };
}

/**
 * The `Passthrough` that runs `instructions`, as each of the signers' vector
 * and system accounts that sign one of them.
 *
 * Accounts: `[instructions sysvar, vector..., {program, accounts...}...]`.
 * Data: `[VectorInstruction.Passthrough, signers (u8), system (u8)...,
 * instructions (u8), {accounts (u8), signer mask (u64 LE), data length
 * (u16 LE), data}...]`. Bit `i` of the mask: account `i` signs.
 */
function passthrough(
  signers: Approval[],
  instructions: TransactionInstruction[]
): TransactionInstruction {
  const signing = new Set(
    instructions.flatMap((ix) => ix.keys.filter((key) => key.isSigner).map((key) => key.pubkey.toBase58()))
  );
  const acting = signers
    .flatMap(({ signer: { address, systemAddress } }) => [
      { vector: address, system: 0, as: address.toBase58() },
      { vector: address, system: 1, as: systemAddress.toBase58() },
    ])
    .filter(({ as }) => signing.has(as));
  if (acting.length === 0) {
    throw new Error("No instruction has one of the accounts as a signer");
  }
  if (acting.length > MAX_PASSTHROUGH_SIGNERS) {
    throw new Error(`Over ${MAX_PASSTHROUGH_SIGNERS} accounts sign the instructions`);
  }
  if (instructions.length > 255) throw new Error("Over 255 instructions");
  for (const ix of instructions) {
    if (ix.keys.length > MAX_ACCOUNTS) throw new Error(`An instruction has over ${MAX_ACCOUNTS} accounts`);
    if (ix.data.length > 0xffff) throw new Error("An instruction has over 64 KB");
  }

  const actors = new Set(acting.map(({ as }) => as));
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      readonly(SYSVAR_INSTRUCTIONS_PUBKEY),
      ...acting.map(({ vector }) => readonly(vector)),
      ...instructions.flatMap((ix) => [
        readonly(ix.programId),
        // The program gives the accounts their signature as it calls.
        ...ix.keys.map((key) => ({
          ...key,
          isSigner: key.isSigner && !actors.has(key.pubkey.toBase58()),
        })),
      ]),
    ],
    data: concatBytes(
      Uint8Array.of(
        VectorInstruction.Passthrough,
        acting.length,
        ...acting.map(({ system }) => system),
        instructions.length
      ),
      ...instructions.flatMap((ix) => [
        Uint8Array.of(ix.keys.length),
        u64(ix.keys.reduce((mask, key, i) => mask | (BigInt(key.isSigner) << BigInt(i)), 0n)),
        u16(ix.data.length),
        ix.data,
      ])
    ),
  });
}

const readonly = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: false });

const u16 = (value: number) => Uint8Array.of(value & 0xff, value >> 8);

const u64 = (value: bigint) => {
  const bytes = new Uint8Array(8);
  view(bytes).setBigUint64(0, value, true);
  return bytes;
};
