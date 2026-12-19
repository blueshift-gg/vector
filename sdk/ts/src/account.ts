/** The program, and its accounts as a client reads them. */
import { Connection, PublicKey } from "@solana/web3.js";

import { isZero, view } from "./bytes.js";

/** The program's instructions: the first byte of an instruction's data. */
export enum VectorInstruction {
  Advance = 0,
  Passthrough = 1,
  Initialize = 2,
  Withdraw = 3,
  Close = 4,
  InitializeNonce = 5,
  CloseNonce = 6,
  Migrate = 7,
}

/** The Vector program: one program for every signing scheme. */
export const PROGRAM_ID = new PublicKey("vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV");

/**
 * The program's own errors, as `ProgramError::Custom(code)`; every other
 * failure is a standard `ProgramError`.
 */
export enum VectorError {
  /** `advance` or `passthrough` ran inside another instruction. */
  NotTopLevel = 0,
  /** `passthrough`: no earlier `advance`, or the first one does not list a signer. */
  NotAdvanced = 1,
  /** `advance`, `closeNonce`: the nonce account belongs to another vector. */
  ForeignNonce = 2,
  /** `advance`, `closeNonce`: the nonce account was created in this slot. */
  FreshNonce = 3,
  /** `close`, `migrate`: the vector account was created or migrated in this slot. */
  FreshVector = 4,
  /** `advance`: the transaction's `validUntil` slot has passed. */
  Expired = 5,
  /** `advance`: an account is listed twice. It signs the transaction once. */
  ListedTwice = 6,
}

/**
 * The account header: `nonce[32] || seed[32] || verifier[32] || created[8] ||
 * bump[1] || system_bump[1] || key_len[2] || state_len[2] || commitment[1] || pad[1]`. The seed is the SHA-256
 * of the verifier and the identity the account was created with; `created` is
 * the slot it was created or last migrated in. The identity follows: the key, and whatever
 * its verifier added to it. Until `initialize` has all of that, the nonce is
 * zero and the account is not yet a vector account.
 */
export const VECTOR_HEADER_LEN = 112;

/** Header of a vector account. The identity follows at offset 112. */
export interface VectorAccount {
  nonce: Uint8Array; // 32 bytes
  seed: Uint8Array; // 32 bytes
  /** The program that checks its signatures. */
  verifier: PublicKey;
  /** The slot the account was created or last migrated in. It cannot close or migrate in that slot. */
  created: bigint;
  bump: number; // 1 byte
  systemBump: number; // 1 byte
  /**
   * The identity as its key made it, without what the verifier added after
   * it: for most keys the public key itself, so `ed25519(identity)` is the
   * account's key. An update may have changed its start since:
   * `parseXmssIdentity` reads XMSS's lowest leaf.
   */
  identity: Uint8Array;
  /** The length of the account's state: the start of the identity. */
  stateLength: number;
}

/** Read a vector account's data. Throws for one that is not finished: nothing signs for it yet. */
export function deserializeVectorAccount(data: Uint8Array): VectorAccount {
  if (data.length < VECTOR_HEADER_LEN) {
    throw new Error(
      `VectorAccount data too short: ${data.length} < ${VECTOR_HEADER_LEN}`
    );
  }
  if (isZero(data.subarray(0, 32))) throw new Error("The vector account is not finished");
  return {
    nonce: data.slice(0, 32),
    seed: data.slice(32, 64),
    verifier: new PublicKey(data.slice(64, 96)),
    created: view(data).getBigUint64(96, true),
    bump: data[104],
    systemBump: data[105],
    identity: data.slice(VECTOR_HEADER_LEN, VECTOR_HEADER_LEN + view(data).getUint16(106, true)),
    stateLength: view(data).getUint16(108, true),
  };
}

/**
 * A nonce account: `nonce[32] || vector[32] || created slot (u64 LE)`. A
 * vector can have any number, each a hash chain of its own, so for a key that
 * never changes transactions signed over different nonce accounts land in any
 * order. A key that changes as it signs (XMSS) changes the vector account
 * too: its transactions land in the order it signed, and one signed at a
 * lower leaf fails once a higher one has landed.
 */
export const NONCE_ACCOUNT_LEN = 72;
export interface NonceAccount {
  /** The current nonce: what `Approval.nonceAccount` takes. */
  nonce: Uint8Array;
  /** The vector account whose key signs over it. */
  vector: PublicKey;
  /** The slot it was created in. It signs and closes from the next. */
  created: bigint;
}

/** Read a nonce account's data. Throws for one that is not initialized. */
export function deserializeNonceAccount(data: Uint8Array): NonceAccount {
  if (data.length !== NONCE_ACCOUNT_LEN) {
    throw new Error(`NonceAccount data must be ${NONCE_ACCOUNT_LEN} bytes, got ${data.length}`);
  }
  if (isZero(data.subarray(0, 32))) throw new Error("The nonce account is not initialized");
  return {
    nonce: data.slice(0, 32),
    vector: new PublicKey(data.slice(32, 64)),
    created: view(data).getBigUint64(64, true),
  };
}

/** Fetch and read a vector account. */
export const fetchVectorAccount = async (connection: Connection, vector: PublicKey) =>
  deserializeVectorAccount(await fetchOwned(connection, vector));

/** Fetch and read a nonce account. */
export const fetchNonceAccount = async (connection: Connection, nonceAccount: PublicKey) =>
  deserializeNonceAccount(await fetchOwned(connection, nonceAccount));

/** The data of an account of the program: anyone can write what they like in another's. */
async function fetchOwned(connection: Connection, address: PublicKey): Promise<Uint8Array> {
  const info = await connection.getAccountInfo(address);
  if (!info) throw new Error(`No account at ${address.toBase58()}`);
  if (!info.owner.equals(PROGRAM_ID)) {
    throw new Error(`${address.toBase58()} is not an account of the Vector program`);
  }
  return info.data;
}
