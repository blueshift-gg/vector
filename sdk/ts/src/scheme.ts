/**
 * What every scheme shares: the {@link Scheme} descriptor, the account
 * header, and PDA derivation.
 */
import { Connection, PublicKey } from "@solana/web3.js";
import { ed25519 } from "@noble/curves/ed25519.js";

import { concatBytes, readU64LE, sha256 } from "./bytes.js";

// ── Constants ────────────────────────────────────────────────────────

export const ADVANCE_DISCRIMINATOR = 0;
export const PASSTHROUGH_DISCRIMINATOR = 1;
export const INITIALIZE_DISCRIMINATOR = 2;
export const WITHDRAW_DISCRIMINATOR = 3;
export const CLOSE_DISCRIMINATOR = 4;
export const INITIALIZE_NONCE_DISCRIMINATOR = 5;

/** The Vector program: one program for every signing scheme. */
export const PROGRAM_ID = new PublicKey("vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV");

/**
 * The program's own errors, as `ProgramError::Custom(code)`; every other
 * failure is a standard `ProgramError`. Checked against the program by
 * `fixtures/program.json`.
 */
export enum VectorError {
  /** `advance` or `passthrough` ran inside another instruction. */
  NotTopLevel = 0,
  /** `passthrough`: no earlier `advance`, or the first one does not list a signer. */
  NotAdvanced = 1,
  /** `advance`, `close`: the nonce account belongs to another vector. */
  ForeignNonce = 2,
  /** `advance`: an account whose key changes (Winternitz, XMSS) signs over a nonce account. */
  KeyRotates = 3,
  /** `advance`, `close`: the nonce account was created in this slot. */
  FreshNonce = 4,
  /** `close`: the vector account was created in this slot. */
  FreshVector = 5,
  /** `advance`: the transaction's `validUntil` slot has passed. */
  Expired = 6,
  /** `advance`: an account is listed twice. It signs the transaction once. */
  ListedTwice = 7,
}

/**
 * The account header: `nonce[32] || seed[32] || verifier[32] || created[8] ||
 * bump[1] || system_bump[1] || pad[6]`. The seed is {@link vectorSeed} of
 * the verifier and the identity the account was created with; `created` is
 * the slot it was created in. The identity follows: the key, as its verifier
 * reads it. Until `initialize` has written the whole of a long identity, the
 * verifier is zero and the account is not yet a vector account.
 */
export const VECTOR_HEADER_LEN = 112;

export const VECTOR_PDA_SEED = new TextEncoder().encode("vector");

// ── Schemes ──────────────────────────────────────────────────────────

/**
 * One signer's part of an advance, as its verifier checks it: the digest the
 * verifier makes, what the identity becomes (none for a key that stays; the
 * digest covers it) and the signature over `"vector:" || digest`.
 */
export type Entry = { digest: Uint8Array; nextKey?: Uint8Array; signature: Uint8Array };

/**
 * A signing scheme: the verifier program that checks its signatures, and
 * that program's check, for verifying offline. Mirrors the `Scheme` struct
 * in the Rust `vector-core` crate.
 */
export interface Scheme {
  /** The verifier program. An account's address commits to it. */
  verifier: PublicKey;
  /**
   * Check that `key` signed `entry`'s digest and may become its next key:
   * false or a throw if not. `key` is what the account stores after its
   * header, and `identity` is what it was created with. Only ML-DSA-44
   * reads `identity`: its `key` is the public key, which it checks against
   * it.
   */
  verify(key: Uint8Array, entry: Entry, identity: Uint8Array): boolean;
}

/** Base class for every offline-verification failure. */
export class VerifyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/**
 * The signature or the next key is unusable before any curve math runs
 * (wrong length, out-of-range scalar, invalid recovery byte, a next key
 * where the scheme takes none), or the transaction is not laid out as an
 * `advance`'s.
 */
export class MalformedSignatureError extends VerifyError {}

/**
 * The key and the identity disagree: a key its verifier cannot read, or an
 * EIP-191 recovery yielding a different address.
 */
export class IdentityMismatchError extends VerifyError {}

/**
 * A program refuses the signature with an error of its own (`code`): the
 * account's verifier (a Winternitz key given as its own next key, an XMSS
 * leaf below the account's counter, the last XMSS leaf keeping its key), or
 * the Vector program (`VectorError.KeyRotates` or `ListedTwice`).
 */
export class RejectedError extends VerifyError {
  constructor(readonly code: number, message: string) {
    super(message);
  }
}

/**
 * The lengths every verifier checks first, as its program does: the key and
 * the signature are as long as the scheme's, and there is a next key if and
 * only if the scheme's key `rotates`.
 */
export function checkEntry(
  lengths: { key: number; signature: number; rotates?: boolean },
  key: Uint8Array,
  entry: Entry
): void {
  if ((entry.nextKey !== undefined) !== (lengths.rotates ?? false)) {
    throw new MalformedSignatureError(
      lengths.rotates ? "the scheme's key changes: a next key is required" : "the scheme's key never changes: no next key"
    );
  }
  if (key.length !== lengths.key) {
    throw new IdentityMismatchError(`key must be ${lengths.key} bytes, got ${key.length}`);
  }
  if (entry.signature.length !== lengths.signature) {
    throw new MalformedSignatureError(
      `signature must be ${lengths.signature} bytes, got ${entry.signature.length}`
    );
  }
}

// ── VectorAccount ────────────────────────────────────────────────────

/** Header of a vector account. The identity follows at offset 112. */
export interface VectorAccount {
  nonce: Uint8Array; // 32 bytes
  seed: Uint8Array; // 32 bytes
  /** The program that checks its signatures. */
  verifier: PublicKey;
  /** The slot the account was created in. It cannot close in that slot. */
  created: bigint;
  bump: number; // 1 byte
  systemBump: number; // 1 byte
}

export function deserializeVectorAccount(data: Uint8Array): VectorAccount {
  if (data.length < VECTOR_HEADER_LEN) {
    throw new Error(
      `VectorAccount data too short: ${data.length} < ${VECTOR_HEADER_LEN}`
    );
  }
  return {
    nonce: data.slice(0, 32),
    seed: data.slice(32, 64),
    verifier: new PublicKey(data.slice(64, 96)),
    created: readU64LE(data, 96),
    bump: data[104],
    systemBump: data[105],
  };
}

// ── PDA ──────────────────────────────────────────────────────────────

/**
 * The PDA seed of the account of `scheme` and `identity`: the SHA-256 of
 * the verifier and the identity.
 */
export function vectorSeed(scheme: Scheme, identity: Uint8Array): Uint8Array {
  return sha256(concatBytes(scheme.verifier.toBytes(), identity));
}

/**
 * Derive `(vector_pda, bump)` for a scheme and the identity its account is
 * created with: what the account first stores after its header. Seeds:
 * `["vector", sha256(verifier || identity)]`.
 */
export function findVectorPda(
  scheme: Scheme,
  identity: Uint8Array
): [PublicKey, number] {
  return findProgramAddressSync([VECTOR_PDA_SEED, vectorSeed(scheme, identity)], PROGRAM_ID);
}

/**
 * Derive the vector account's system PDA, `[vector]`, and its bump. It
 * belongs to the System program; a passthrough can sign as it.
 */
export function findSystemPda(vector: PublicKey): [PublicKey, number] {
  return findProgramAddressSync([vector.toBytes()], PROGRAM_ID);
}

/**
 * What a signature over a nonce account is over, in place of a nonce:
 * `SHA256(nonce account's nonce || vector's own nonce)`. Moving the vector's
 * own nonce changes it for every nonce account of the vector.
 */
export function signedNonce(nonce: Uint8Array, vectorNonce: Uint8Array): Uint8Array {
  return sha256(nonce, vectorNonce);
}

/** A nonce account: `nonce[32] || vector[32] || created slot (u64 LE)`. */
export const NONCE_ACCOUNT_LEN = 72;
export class NonceAccount {
  constructor(
    /** The current nonce; sign over {@link signedNonce} of it. */
    readonly nonce: Uint8Array,
    /** The vector account whose key signs over it. */
    readonly vector: PublicKey,
    /** The slot it was created in. It signs and closes from the next. */
    readonly created: bigint
  ) {}

  /** Read a nonce account's data, as `@solana/web3.js`'s `NonceAccount`. */
  static fromAccountData(data: Uint8Array): NonceAccount {
    if (data.length !== NONCE_ACCOUNT_LEN) {
      throw new Error(`NonceAccount data must be ${NONCE_ACCOUNT_LEN} bytes, got ${data.length}`);
    }
    return new NonceAccount(data.slice(0, 32), new PublicKey(data.slice(32, 64)), readU64LE(data, 64));
  }
}

const PDA_MARKER = new TextEncoder().encode("ProgramDerivedAddress");

/**
 * `@solana/web3.js` 3 only derives PDAs asynchronously (`PublicKey.findProgramAddress`), and the builders here
 * are synchronous. Same algorithm: try bumps from 255 down and take the first
 * hash that is off the ed25519 curve.
 */
function findProgramAddressSync(
  seeds: Uint8Array[],
  programId: PublicKey
): [PublicKey, number] {
  const programBytes = programId.toBytes();
  const totalLen =
    seeds.reduce((n, s) => n + s.length, 0) + 1 + programBytes.length + PDA_MARKER.length;
  const buf = new Uint8Array(totalLen);
  let off = 0;
  for (const s of seeds) {
    buf.set(s, off);
    off += s.length;
  }
  const bumpOffset = off;
  off += 1;
  buf.set(programBytes, off);
  off += programBytes.length;
  buf.set(PDA_MARKER, off);

  for (let bump = 255; bump >= 0; bump--) {
    buf[bumpOffset] = bump;
    const hash = sha256(buf);
    if (!isOnCurve(hash)) {
      return [new PublicKey(hash), bump];
    }
  }
  throw new Error("Unable to find a viable PDA bump seed");
}

function isOnCurve(point: Uint8Array): boolean {
  try {
    ed25519.Point.fromBytes(point);
    return true;
  } catch {
    return false;
  }
}

// ── Query ────────────────────────────────────────────────────────────

/**
 * Fetch and read a vector account. One whose verifier is still zero is
 * unfinished: its identity is not whole yet, and it signs nothing.
 */
export async function fetchVectorAccount(
  connection: Connection,
  scheme: Scheme,
  identity: Uint8Array
): Promise<VectorAccount> {
  const [pda] = findVectorPda(scheme, identity);
  const info = await connection.getAccountInfo(pda);
  if (!info) {
    throw new Error("Vector account not found");
  }
  return deserializeVectorAccount(info.data);
}

export async function fetchNonceAccount(
  connection: Connection,
  nonceAccount: PublicKey
): Promise<NonceAccount> {
  const info = await connection.getAccountInfo(nonceAccount);
  if (!info) {
    throw new Error("Nonce account not found");
  }
  return NonceAccount.fromAccountData(info.data);
}
