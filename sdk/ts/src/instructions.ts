/**
 * Vector's own instructions, for an account to run on itself through
 * `execute`, and the one that opens a nonce account.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";

import { PROGRAM_ID, VectorInstruction } from "./account.js";
import { fits, view } from "./bytes.js";

/**
 * Build an `initializeNonce`: make `nonceAccount` a nonce account of `vector`.
 * It signs from the next slot. Put it after the System `createAccount` that
 * creates the account, assigned to the program with `NONCE_ACCOUNT_LEN`
 * bytes; the nonce account signs both.
 *
 * Accounts: `[nonceAccount(signer, writable), vector]`.
 * Data: `[VectorInstruction.InitializeNonce]`.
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
    data: Uint8Array.of(VectorInstruction.InitializeNonce),
  });
}

/**
 * Build a `close`: every lamport of the vector account goes to `closeTo`, and
 * it is removed. Run it through `execute`, as the account.
 *
 * The address derives from the key the account was created with, so after a
 * close whoever holds that key can create it again, migrated or not, and take
 * what still names it. Before closing, empty the system account, close the
 * nonce accounts and revoke every authority that names either address: most
 * of all when the account migrated away from a key that leaked.
 */
export function createCloseInstruction(
  vector: PublicKey,
  closeTo: PublicKey
): TransactionInstruction {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: vector, isSigner: true, isWritable: true },
      { pubkey: closeTo, isSigner: false, isWritable: true },
    ],
    data: Uint8Array.of(VectorInstruction.Close),
  });
}

/** Build a `closeNonce`, like {@link createCloseInstruction}, for one of the vector's nonce accounts. */
export function createCloseNonceInstruction(
  vector: PublicKey,
  nonceAccount: PublicKey,
  closeTo: PublicKey
): TransactionInstruction {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: vector, isSigner: true, isWritable: false },
      { pubkey: nonceAccount, isSigner: false, isWritable: true },
      { pubkey: closeTo, isSigner: false, isWritable: true },
    ],
    data: Uint8Array.of(VectorInstruction.CloseNonce),
  });
}

/**
 * Build a `withdraw`: `lamports` of the vector account, above its rent, go to
 * the receiver. Run it through `execute`, as the account.
 */
export function createWithdrawInstruction(
  vector: PublicKey,
  receiver: PublicKey,
  lamports: bigint
): TransactionInstruction {
  const data = new Uint8Array(1 + 8);
  data[0] = VectorInstruction.Withdraw;
  view(data).setBigUint64(1, fits(64, lamports, "lamports"), true);
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: vector, isSigner: true, isWritable: true },
      { pubkey: receiver, isSigner: false, isWritable: true },
    ],
    data,
  });
}
