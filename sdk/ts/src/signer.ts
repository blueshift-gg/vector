/**
 * A key and the account it controls, and the instructions that act as it.
 *
 * Everything here is built from the lower-level functions of
 * `instructions.ts` and `message.ts`, in the one order that works.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";

import { findSystemPda, findVectorPda, signedNonce } from "./account.js";
import {
  createAdvanceInstructions,
  createInitializeInstructions,
  createPassthroughInstruction,
  type PassthroughSigner,
  type Signed,
} from "./instructions.js";
import { advanceMessage } from "./message.js";

/**
 * A key that controls a vector account, whatever its verifier. Each scheme
 * makes one from a public key and a function that signs bytes
 * (`ed25519Signer` and the like), so the code that uses it never depends on
 * the scheme.
 */
export interface VectorSigner {
  /** The program that checks its signatures. */
  verifier: PublicKey;
  /** What the account is created with: the key, as its verifier reads it. */
  identity: Uint8Array;
  /** Length of the identity once its verifier has added to it. Default: that of `identity`. */
  identityLength?: number;
  /** What the account stores next, for a key that rotates. */
  nextKey?: Uint8Array;
  /** Sign an advance's message, as the verifier checks it. */
  sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Signs bytes: a local key, a wallet, or a device that answers later. */
export type SignBytes = (bytes: Uint8Array) => Uint8Array | Promise<Uint8Array>;

/** The vector account of a signer: what holds the key, and signs for most programs. */
export function vectorAddress({ verifier, identity }: VectorSigner): PublicKey {
  return findVectorPda(verifier, identity)[0];
}

/**
 * The system account of a signer, for what only an account of the System
 * program can do: System transfers, or paying for new accounts.
 */
export function systemAddress(signer: VectorSigner): PublicKey {
  return findSystemPda(vectorAddress(signer))[0];
}

/**
 * Create the account of a signer, paid for by `payer`. One instruction for
 * most verifiers. For one that adds to the key, as many as it takes, in one
 * transaction or several.
 */
export function initialize(payer: PublicKey, signer: VectorSigner): TransactionInstruction[] {
  const { verifier, identity, identityLength = identity.length } = signer;
  return createInitializeInstructions(payer, verifier, identity, identityLength);
}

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
 * Keys that rotate sign last, so none is spent on a transaction that another
 * signer then refuses.
 */
export async function execute(params: ExecuteParams): Promise<Executed> {
  const { signers, feePayer, instructions, before = [], after = [], validUntil } = params;
  if (signers.length === 0) throw new Error("A transaction needs at least one signer");

  const acts = (address: PublicKey) =>
    instructions.some((ix) => ix.keys.some((key) => key.isSigner && key.pubkey.equals(address)));
  const acting = signers.flatMap(({ signer }): PassthroughSigner[] => {
    const { verifier, identity } = signer;
    return [
      ...(acts(vectorAddress(signer)) ? [{ verifier, identity }] : []),
      ...(acts(systemAddress(signer)) ? [{ verifier, identity, system: true }] : []),
    ];
  });
  if (instructions.length > 0 && acting.length === 0) {
    throw new Error("No instruction has one of the accounts as a signer");
  }
  const post = [
    ...(instructions.length > 0 ? [createPassthroughInstruction(acting, instructions)] : []),
    ...after,
  ];

  const listed = signers.map(({ signer, nonce, nonceAccount }) => ({
    verifier: signer.verifier,
    identity: signer.identity,
    nextKey: signer.nextKey,
    nonceAccount: nonceAccount?.address,
    nonce: nonceAccount ? signedNonce(nonceAccount.nonce, nonce) : nonce,
  }));
  const message = advanceMessage(listed, before, post, feePayer, validUntil);

  const signed: Signed[] = listed.map((signer) => ({ ...signer, signature: new Uint8Array() }));
  for (const rotates of [false, true]) {
    for (const [i, { signer }] of signers.entries()) {
      if ((signer.nextKey !== undefined) === rotates) signed[i].signature = await signer.sign(message);
    }
  }

  return {
    instructions: [...before, ...createAdvanceInstructions(message, signed, validUntil), ...post],
    nextNonce: message,
  };
}
