/** A key of one verifier, its account, and its approval of a transaction. */
import { PublicKey, SystemProgram, TransactionInstruction, type AccountMeta } from "@solana/web3.js";

import { PROGRAM_ID, VECTOR_HEADER_LEN, VectorInstruction } from "./account.js";
import { findSystemPda, findVectorPda } from "./address.js";
import { concatBytes, fits, sha256, u16 } from "./bytes.js";

/**
 * What a key signs for a transaction's `digest`: `"vector:" || digest`,
 * never the digest alone, so a signature made for some other purpose over 32
 * bytes (a login challenge, say) is not an authorization.
 */
export const signed = (digest: Uint8Array): Uint8Array =>
  concatBytes(new TextEncoder().encode("vector:"), digest);

/** The SHA-256 of {@link signed}: what a scheme that signs 32 bytes signs. */
export const signedHash = (digest: Uint8Array): Uint8Array => sha256(signed(digest));

/** Signs bytes: a local key, a wallet, or a device that answers later. */
export type SignBytes = (bytes: Uint8Array) => Uint8Array | Promise<Uint8Array>;

/**
 * A public key of one verifier, as that verifier's client knows it: what the
 * account holds, and what its signatures look like. No private key. Each
 * scheme makes one from a public key (`ed25519(publicKey)` and the like), so
 * the code that uses it never depends on the scheme.
 *
 * `U` names the update a signature writes, for a key that changes as it
 * signs: the leaf that signs (XMSS). Nothing for a key that never changes.
 */
/** One update of a state: `bytes` over it from `offset`. */
export interface StateUpdate {
  readonly offset: number;
  readonly bytes: Uint8Array;
}

export interface Key<U = void> {
  /** The program that checks its signatures. */
  readonly verifier: PublicKey;
  /** What the account is created with: the key, as its verifier reads it. */
  readonly identity: Uint8Array;
  /**
   * Length of the identity once its verifier has added to it: at least that
   * of {@link Key.identity}, and with the header within the 10 MiB an account
   * holds.
   */
  readonly identityLength: number;
  /**
   * The length of the account's state, the start of the identity, as its
   * verifier requires: 0 for a key that never changes.
   */
  readonly stateLength: number;
  /** Length of a signature as its `Verify` carries it: the digest covers it. */
  readonly signatureLength: number;
  /**
   * Accounts its verifier reads besides the vector account and the digest:
   * its `Verify` lists them after those two, and the digest covers them.
   * None if absent.
   */
  readonly verifyAccounts?: readonly AccountMeta[];
  /**
   * What a signature named by `update` writes over the start of the identity,
   * as its verifier checks it. The digest covers it. Throws for an update its
   * verifier refuses: `at` calls it once, before anything is signed, and
   * gives what it returns to {@link Key.updates} and {@link Key.encode}. It
   * and `updates` are pure in their input: the same `update` makes the same
   * bytes. Where the verifier lets the signer choose the next state, the
   * signer picks `update` or checks it: never take it from whoever coordinates
   * the transaction.
   */
  update(update: U): Uint8Array;
  /**
   * The updates a signature named by `update` writes over the state: each an
   * offset in it and the bytes there, in order, none over another, all within
   * {@link Key.stateLength}. The digest covers them, and the verifier checks
   * the state they make. `bytes` is what {@link Key.update} returned for it.
   * Without it, `bytes` over the start of the state, or none if it is empty.
   */
  updates?(update: U, bytes: Uint8Array): StateUpdate[];
  /** What the private key signs for a transaction's `digest`. */
  message(digest: Uint8Array): Uint8Array;
  /**
   * A signature of {@link Key.message} as its `Verify` carries it, after
   * `update` ({@link Key.update}). Throws for one that cannot be the key's
   * there: `execute` calls it before the next key signs.
   */
  encode(update: Uint8Array, signature: Uint8Array): Uint8Array;
}

/**
 * The key of a verifier with no client here. `message` defaults to
 * {@link signed}, `encode` to the signature as it is, `identityLength` to
 * that of `identity`, and a key that never changes has no update.
 */
export function verifierKey<U = void>(key: {
  verifier: PublicKey;
  identity: Uint8Array;
  signatureLength: number;
  verifyAccounts?: readonly AccountMeta[];
  identityLength?: number;
  stateLength?: number;
  update?: (update: U) => Uint8Array;
  updates?: (update: U, bytes: Uint8Array) => StateUpdate[];
  message?: (digest: Uint8Array) => Uint8Array;
  encode?: (update: Uint8Array, signature: Uint8Array) => Uint8Array;
}): Key<U> {
  return {
    verifier: key.verifier,
    identity: Uint8Array.from(key.identity),
    signatureLength: key.signatureLength,
    identityLength: key.identityLength ?? key.identity.length,
    stateLength: Number(fits(16, key.stateLength ?? 0, "stateLength")),
    update: key.update ?? (() => new Uint8Array()),
    ...(key.updates && { updates: key.updates }),
    ...(key.verifyAccounts && { verifyAccounts: key.verifyAccounts }),
    message: key.message ?? signed,
    encode: key.encode ?? ((_, signature) => signature),
  };
}

/** One account's part in a transaction: its key, its nonce, its update. */
export interface Approval {
  readonly key: Key<any>;
  /** The vector account. */
  readonly address: PublicKey;
  /** Its system account. */
  readonly systemAddress: PublicKey;
  /** The vector account's own nonce. */
  nonce: Uint8Array;
  /** What its key's `update` makes, as its `encode` reads it. */
  readonly update: Uint8Array;
  /** What its signature writes over its state. */
  readonly updates: StateUpdate[];
  /** The nonce account it signs over instead, if any. */
  nonceAccount?: { address: PublicKey; nonce: Uint8Array };
}

/** A vector account, and the key it holds. */
export interface Account<U = void> {
  readonly key: Key<U>;
  /** The vector account: what holds the key, and signs for most programs. */
  readonly address: PublicKey;
  /**
   * Its system account, for what only an account of the System program can
   * do: System transfers, or paying for new accounts.
   */
  readonly systemAddress: PublicKey;
  /**
   * Create the account, paid for by `payer`. One instruction for most
   * verifiers. For one that adds to the key, as many as it takes, in one
   * transaction or several: anyone can send the later ones.
   *
   * Accounts: `[payer, vector, system program, verifier]`. Data:
   * `[VectorInstruction.Initialize, stateLength (u16 LE), ...identity]`,
   * the later ones without the identity.
   */
  initialize(payer: PublicKey): TransactionInstruction[];
  /**
   * Move the account to `key`: a `Migrate`, which names it by its hash and
   * which the account signs, then {@link Account.initialize} of `key` at this
   * address. Run the first through `execute`, as the current key. The others
   * go in its `after` or in other transactions, sent by anyone. `payer` signs
   * the `Migrate` too, and tops up the rent of an identity under 32 bytes,
   * which grows to hold the hash. Then `vector(key, address)` is the
   * account.
   *
   * `key` does not sign here, so make sure that it can, and keep its bytes
   * until the last lands: an account whose key is lost is lost. The address
   * stays the first key's: once the account is closed, that key can create it
   * again (see `createCloseInstruction`).
   */
  migrate(payer: PublicKey, key: Key<any>): TransactionInstruction[];
  /**
   * Sign at `nonce`, the account's, with the update `update` names: none for
   * a key that never changes.
   */
  at(nonce: Uint8Array, ...update: U extends void ? [] : [U]): Approval;
}

/**
 * The account created with `key`, or the one at `address` that holds it:
 * an account that migrated to `key` keeps the address of its first key.
 */
export function vector<U = void>(key: Key<U>, address?: PublicKey): Account<U> {
  const vector = address ?? findVectorPda(key.verifier, key.identity)[0];
  const systemAddress = findSystemPda(vector)[0];
  return {
    key,
    address: vector,
    systemAddress,
    initialize: (payer) => create(payer, vector, key),
    migrate: (payer, to) => [
      new TransactionInstruction({
        programId: PROGRAM_ID,
        keys: [
          { pubkey: vector, isSigner: true, isWritable: true },
          { pubkey: to.verifier, isSigner: false, isWritable: false },
          { pubkey: payer, isSigner: true, isWritable: true },
          { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: concatBytes(
          Uint8Array.of(VectorInstruction.Migrate),
          u16(to.stateLength),
          sha256(to.verifier.toBytes(), to.identity)
        ),
      }),
      ...create(payer, vector, to),
    ],
    at: (nonce, ...update) => {
      const bytes = key.update(update[0] as U);
      return {
        key,
        address: vector,
        systemAddress,
        nonce,
        update: bytes,
        updates: key.updates
          ? key.updates(update[0] as U, bytes)
          : bytes.length > 0
            ? [{ offset: 0, bytes }]
            : [],
      };
    },
  };
}

/** The most a verifier adds to an identity in one answer. */
const EXPAND_LEN = 1024;

/** The most an account grows in one instruction. */
export const MAX_PERMITTED_DATA_INCREASE = 10240;

/** The most data an account holds: `MAX_PERMITTED_DATA_LENGTH` of solana-system-interface. */
export const MAX_ACCOUNT_LEN = 10 * 1024 * 1024;

/** The instructions that store `key` in the account at `vector`. */
function create(payer: PublicKey, vector: PublicKey, key: Key<any>): TransactionInstruction[] {
  const first = new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: vector, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: key.verifier, isSigner: false, isWritable: false },
    ],
    data: concatBytes(
      Uint8Array.of(VectorInstruction.Initialize),
      u16(key.stateLength),
      key.identity
    ),
  });
  const later = new TransactionInstruction({ ...first, data: first.data.subarray(0, 3) });

  // Each `Initialize` asks the verifier at least once, then again while the
  // account can still grow by a whole `EXPAND_LEN`, and appends an answer
  // that fits; an account grows by `MAX_PERMITTED_DATA_INCREASE` bytes an
  // instruction. Every answer but the last is `EXPAND_LEN` bytes, and a
  // shorter one, nothing included, is the last.
  const { identityLength } = key;
  if (
    !Number.isSafeInteger(identityLength) ||
    identityLength < key.identity.length ||
    identityLength > MAX_ACCOUNT_LEN - VECTOR_HEADER_LEN
  ) {
    throw new Error("identityLength is less than the identity's, or more than an account holds");
  }
  const whole = VECTOR_HEADER_LEN + identityLength;
  let len = VECTOR_HEADER_LEN + key.identity.length;
  let limit = MAX_PERMITTED_DATA_INCREASE;
  const instructions = [first];
  for (;;) {
    for (;;) {
      const answer = Math.min(EXPAND_LEN, whole - len);
      if (len + answer > limit) break;
      len += answer;
      if (answer < EXPAND_LEN) return instructions;
      if (len + EXPAND_LEN > limit) break;
    }
    limit = len + MAX_PERMITTED_DATA_INCREASE;
    instructions.push(later);
  }
}
