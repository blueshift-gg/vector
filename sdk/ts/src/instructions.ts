/**
 * Instruction builders, for an account of any verifier.
 */
import {
  PublicKey,
  SystemProgram,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  TransactionInstruction,
} from "@solana/web3.js";

import { concatBytes, NEVER_EXPIRES, VALID_UNTIL_LEN, view } from "./bytes.js";
import {
  findSystemPda,
  findVectorPda,
  PROGRAM_ID,
  VECTOR_HEADER_LEN,
  INITIALIZE_DISCRIMINATOR,
  ADVANCE_DISCRIMINATOR,
  CLOSE_DISCRIMINATOR,
  CLOSE_NONCE_DISCRIMINATOR,
  PASSTHROUGH_DISCRIMINATOR,
  WITHDRAW_DISCRIMINATOR,
  INITIALIZE_NONCE_DISCRIMINATOR,
} from "./account.js";

// ── Initialize ───────────────────────────────────────────────────────

/** The most an account grows in one instruction. */
export const MAX_PERMITTED_DATA_INCREASE = 10240;

/**
 * Build an `initialize` instruction for `identity`: the key the account is
 * created with, as its verifier reads it. The program asks the verifier
 * what follows the key: nothing, for most. For one that adds to it, see
 * {@link createInitializeInstructions}.
 *
 * Accounts: `[payer, vector_pda, system_program, verifier]`.
 * Data: `[INITIALIZE_DISCRIMINATOR, ...identity]`.
 */
export function createInitializeInstruction(
  payer: PublicKey,
  verifier: PublicKey,
  identity: Uint8Array
): TransactionInstruction {
  const [vectorPda] = findVectorPda(verifier, identity);
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: vectorPda, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: verifier, isSigner: false, isWritable: false },
    ],
    data: concatBytes(Uint8Array.of(INITIALIZE_DISCRIMINATOR), identity),
  });
}

/** The most a verifier adds to an identity in one answer. */
const EXPAND_LEN = 1024;

/**
 * Build the `initialize` instructions of an account whose verifier adds to
 * its key: the first with the key, then as many without it as the account
 * takes to hold `identityLen` bytes, the key and all the verifier adds. They
 * fit one transaction or several, and anyone can send the later ones.
 */
export function createInitializeInstructions(
  payer: PublicKey,
  verifier: PublicKey,
  key: Uint8Array,
  identityLen: number
): TransactionInstruction[] {
  const first = createInitializeInstruction(payer, verifier, key);
  const later = new TransactionInstruction({ ...first, data: first.data.subarray(0, 1) });

  // `Initialize` appends what the verifier returns, a whole `EXPAND_LEN`
  // at a time, while the account can still grow by one, and an account
  // grows by `MAX_PERMITTED_DATA_INCREASE` bytes an instruction.
  const whole = VECTOR_HEADER_LEN + identityLen;
  let len = VECTOR_HEADER_LEN + key.length;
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

// ── Advance ──────────────────────────────────────────────────────────

/**
 * One signer of an `advance`: its account, the nonce account it signs over if
 * not its own nonce, and for a verifier whose key rotates
 * what the account stores next. The expiry is the advance's, not a signer's.
 */
export type AdvanceSigner = {
  verifier: PublicKey;
  /** The identity the account was created with. */
  identity: Uint8Array;
  /** A nonce account of the vector, whose nonce the signature is over and moves. */
  nonceAccount?: PublicKey;
  /** What the account stores next; the message covers it. */
  nextKey?: Uint8Array;
};

/** One signer of an advance with its signature, over `signed` of the advance's message. */
export type Signed = AdvanceSigner & { signature: Uint8Array };

/**
 * Build the instructions of an advance: the `Verify` of each signer, in
 * order, then the `advance`. Put them together, in this order, after the
 * transaction's pre-instructions. Every signer signs the one `message`, their
 * `advanceMessage`. The advance moves the nonces to it; pair it with
 * {@link createPassthroughInstruction} to act.
 *
 * `validUntil` is the last slot the transaction may land in, for every
 * signer: the message covers it, so no one can extend it alone. Without one
 * it never expires.
 *
 * A `Verify`'s accounts, read-only: `[vector_pda, message]`.
 * The message is an address only: no account is there. Its data: `[0]`, or
 * `[1, ...nextKey]`, then the signature. The advance's accounts:
 * `[{vector_pda(writable), nonceAccount(writable)?}..., instructions_sysvar]`,
 * and its data: `[ADVANCE_DISCRIMINATOR, validUntil(u64 LE)]`.
 */
export function createAdvanceInstructions(
  message: Uint8Array,
  signed: Signed[],
  validUntil?: bigint | number
): TransactionInstruction[] {
  if (signed.length === 0) throw new Error("An advance needs at least one signer");
  const until = BigInt(validUntil ?? NEVER_EXPIRES);
  if (until < 0n || until > NEVER_EXPIRES) throw new Error("validUntil must fit a u64");
  const data = new Uint8Array(1 + VALID_UNTIL_LEN);
  data[0] = ADVANCE_DISCRIMINATOR;
  view(data).setBigUint64(1, until, true);

  const accounts = signed.map(({ verifier, identity, nonceAccount }) => [
    findVectorPda(verifier, identity)[0],
    ...(nonceAccount ? [nonceAccount] : []),
  ]);
  return [
    ...signed.map(({ verifier, nextKey = new Uint8Array(), signature }, i) => {
      return new TransactionInstruction({
        programId: verifier,
        keys: [accounts[i][0], new PublicKey(message)].map((pubkey) => ({
          pubkey,
          isSigner: false,
          isWritable: false,
        })),
        data: concatBytes(Uint8Array.of(Number(nextKey.length !== 0)), nextKey, signature),
      });
    }),
    new TransactionInstruction({
      programId: PROGRAM_ID,
      keys: [
        ...accounts.flat().map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })),
        { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      ],
      data,
    }),
  ];
}

// ── Passthrough ──────────────────────────────────────────────────────

/** Most signers one `passthrough` takes: the runtime's limit on signers of one call. */
export const MAX_PASSTHROUGH_SIGNERS = 16;

/**
 * Who a passthrough signs as: a vector account, or with `system` its system
 * PDA ({@link findSystemPda}) for what only a system account can do, such as
 * a System `Transfer`.
 */
export type PassthroughSigner = { verifier: PublicKey; identity: Uint8Array; system?: boolean };

/**
 * Build a `passthrough`: run `subInstructions` as `signers`, each a vector
 * account or its system PDA, which sign each of them. The transaction's
 * first `advance` must come earlier and list every one of the accounts. That
 * advance's signatures cover the whole transaction, so there is no second
 * signature here.
 *
 * Accounts: `[instructions_sysvar, vector_pda..., sub_ix_program, ...sub_ix
 * accounts...]`. Data: `[disc, num_signers(u8), system(u8)..., num_ixs(u8),
 * {num_accounts(u8), data_len(u16 LE), data}...]`.
 */
export function createPassthroughInstruction(
  signers: PassthroughSigner[],
  subInstructions: TransactionInstruction[]
): TransactionInstruction {
  if (signers.length === 0 || signers.length > MAX_PASSTHROUGH_SIGNERS) {
    throw new Error(
      `A passthrough takes 1 to ${MAX_PASSTHROUGH_SIGNERS} signers, got ${signers.length}`
    );
  }
  if (subInstructions.length > 255) {
    throw new Error(
      `Too many sub-instructions: ${subInstructions.length} (max 255)`
    );
  }

  const keys = [
    { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
  ];
  const addresses: PublicKey[] = [];
  for (const { verifier, identity, system = false } of signers) {
    const [vectorPda] = findVectorPda(verifier, identity);
    keys.push({ pubkey: vectorPda, isSigner: false, isWritable: false });
    addresses.push(system ? findSystemPda(vectorPda)[0] : vectorPda);
  }

  for (const ix of subInstructions) {
    keys.push({ pubkey: ix.programId, isSigner: false, isWritable: false });
    for (const meta of ix.keys) {
      // The program gives the signers their signature during CPI.
      keys.push({
        pubkey: meta.pubkey,
        isSigner: meta.isSigner && !addresses.some((a) => a.equals(meta.pubkey)),
        isWritable: meta.isWritable,
      });
    }
  }

  const header = Uint8Array.of(
    PASSTHROUGH_DISCRIMINATOR,
    signers.length,
    ...signers.map(({ system = false }) => Number(system)),
    subInstructions.length
  );
  let dataLen = header.length;
  for (const ix of subInstructions) {
    dataLen += 1 + 2 + ix.data.length;
  }

  const data = new Uint8Array(dataLen);
  data.set(header);
  let off = header.length;

  for (const ix of subInstructions) {
    if (ix.keys.length > 255) {
      throw new Error(
        `Sub-instruction has too many accounts: ${ix.keys.length} (max 255)`
      );
    }
    if (ix.data.length > 65535) {
      throw new Error(
        `Sub-instruction data too long: ${ix.data.length} (max 65535)`
      );
    }
    data[off++] = ix.keys.length;
    view(data).setUint16(off, ix.data.length, true);
    off += 2;
    data.set(ix.data, off);
    off += ix.data.length;
  }

  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys,
    data,
  });
}

// ── Nonce accounts ───────────────────────────────────────────────────

/**
 * Build an `initializeNonce`: make `nonceAccount` a nonce account of `vector`.
 * It signs from the next slot. Put it after the System `createAccount` that
 * creates the account, assigned to the program with `NONCE_ACCOUNT_LEN`
 * bytes; the nonce account signs both.
 *
 * Accounts: `[nonceAccount(signer, writable), vector]`.
 * Data: `[INITIALIZE_NONCE_DISCRIMINATOR]`.
 */
export function createInitializeNonceInstruction(
  nonceAccount: PublicKey,
  vector: PublicKey
): TransactionInstruction {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: nonceAccount, isSigner: true, isWritable: true },
      { pubkey: vector, isSigner: false, isWritable: false },
    ],
    data: Uint8Array.of(INITIALIZE_NONCE_DISCRIMINATOR),
  });
}

// ── Close / Withdraw subinstructions ──────────────────────────────────

/**
 * Build a `close` of the vector account to run inside a `passthrough`. On
 * its own it fails: only a passthrough makes the vector account a signer.
 */
export function createCloseSubinstruction(
  verifier: PublicKey,
  identity: Uint8Array,
  closeTo: PublicKey
): TransactionInstruction {
  const [vectorPda] = findVectorPda(verifier, identity);
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: vectorPda, isSigner: false, isWritable: true },
      { pubkey: closeTo, isSigner: false, isWritable: true },
    ],
    data: Uint8Array.of(CLOSE_DISCRIMINATOR),
  });
}

/**
 * Build a `closeNonce` to run inside a `passthrough`, like {@link
 * createCloseSubinstruction}: the lamports of one of the vector's nonce
 * accounts go to `closeTo`, and it is removed.
 */
export function createCloseNonceSubinstruction(
  verifier: PublicKey,
  identity: Uint8Array,
  nonceAccount: PublicKey,
  closeTo: PublicKey
): TransactionInstruction {
  const [vectorPda] = findVectorPda(verifier, identity);
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: vectorPda, isSigner: false, isWritable: false },
      { pubkey: nonceAccount, isSigner: false, isWritable: true },
      { pubkey: closeTo, isSigner: false, isWritable: true },
    ],
    data: Uint8Array.of(CLOSE_NONCE_DISCRIMINATOR),
  });
}

/**
 * Build a `withdraw` to run inside a `passthrough`, like {@link
 * createCloseSubinstruction}.
 */
export function createWithdrawSubinstruction(
  verifier: PublicKey,
  identity: Uint8Array,
  receiver: PublicKey,
  lamports: bigint
): TransactionInstruction {
  const [vectorPda] = findVectorPda(verifier, identity);
  const data = new Uint8Array(1 + 8);
  data[0] = WITHDRAW_DISCRIMINATOR;
  view(data).setBigUint64(1, lamports, true);
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: vectorPda, isSigner: false, isWritable: true },
      { pubkey: receiver, isSigner: false, isWritable: true },
    ],
    data,
  });
}
