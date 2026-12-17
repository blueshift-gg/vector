/** A key, and the account it controls. */
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";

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
 * A key that controls a vector account, whatever its verifier. Each scheme
 * makes one from a public key and a function that signs bytes
 * (`ed25519Signer` and the like), so the code that uses it never depends on
 * the scheme.
 */
export interface VectorSigner {
  /** The vector account: what holds the key, and signs for most programs. */
  readonly address: PublicKey;
  /**
   * Its system account, for what only an account of the System program can do:
   * System transfers, or paying for new accounts.
   */
  readonly systemAddress: PublicKey;
  /** The program that checks its signatures. */
  readonly verifier: PublicKey;
  /** What the account is created with: the key, as its verifier reads it. */
  readonly identity: Uint8Array;
  /** Length of the identity once its verifier has added to it. */
  readonly identityLength: number;
  /**
   * The most bytes of the identity, from its start, that an update writes, as
   * its verifier requires: 0 for a key that never changes.
   */
  readonly mutableLength: number;
  /**
   * What the next transaction writes over the start of the identity, as its
   * verifier checks it (Winternitz: the hash of the next key; XMSS: the next
   * leaf). The digest covers it. Empty for most. A key with an update signs
   * last.
   */
  readonly update: Uint8Array;
  /** Length of its signatures: the digest covers it. */
  readonly signatureLength: number;
  /** Sign a transaction's digest: the signature as the verifier reads it. */
  readonly sign: SignBytes;
}

/**
 * The signer of a key of any verifier, for one that has no client here.
 * `sign` signs a transaction's digest as the verifier checks it: most are
 * over {@link signed} of it.
 */
export function vectorSigner(key: {
  verifier: PublicKey;
  identity: Uint8Array;
  /** Length of its signatures: the digest covers it. */
  signatureLength: number;
  sign: SignBytes;
  /** Default: that of `identity`, for a verifier that adds nothing to it. */
  identityLength?: number;
  /** Default: 0, a key that never changes. */
  mutableLength?: number;
  /** Default: none. */
  update?: Uint8Array;
}): VectorSigner {
  const [address] = findVectorPda(key.verifier, key.identity);
  return {
    ...key,
    identityLength: key.identityLength ?? key.identity.length,
    mutableLength: Number(fits(16, key.mutableLength ?? 0, "mutableLength")),
    update: key.update ?? new Uint8Array(),
    address,
    systemAddress: findSystemPda(address)[0],
  };
}

/**
 * The signer of an account that migrated to `signer`'s key: its address is
 * still that of its first key.
 */
export const atAddress = (vector: PublicKey, signer: VectorSigner): VectorSigner => ({
  ...signer,
  address: vector,
  systemAddress: findSystemPda(vector)[0],
});

/** The most a verifier adds to an identity in one answer. */
const EXPAND_LEN = 1024;

/** The most an account grows in one instruction. */
export const MAX_PERMITTED_DATA_INCREASE = 10240;

/**
 * Create the account of a signer, paid for by `payer`. One instruction for
 * most verifiers. For one that adds to the key, as many as it takes, in one
 * transaction or several: anyone can send the later ones.
 *
 * Accounts: `[payer, vector, system program, verifier]`. Data:
 * `[VectorInstruction.Initialize, mutableLength (u16 LE), ...identity]`, the
 * later ones without the identity.
 */
export function initialize(payer: PublicKey, signer: VectorSigner): TransactionInstruction[] {
  const first = new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: signer.address, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: signer.verifier, isSigner: false, isWritable: false },
    ],
    data: concatBytes(
      Uint8Array.of(VectorInstruction.Initialize),
      u16(signer.mutableLength),
      signer.identity
    ),
  });
  const later = new TransactionInstruction({ ...first, data: first.data.subarray(0, 3) });

  // `Initialize` appends what the verifier returns, a whole `EXPAND_LEN`
  // at a time, while the account can still grow by one, and an account
  // grows by `MAX_PERMITTED_DATA_INCREASE` bytes an instruction.
  const whole = VECTOR_HEADER_LEN + signer.identityLength;
  let len = VECTOR_HEADER_LEN + signer.identity.length;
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

/**
 * Migrate the account at `signer.address` ({@link atAddress}) to `signer`'s
 * key: {@link initialize}, but the first instruction is a `Migrate`, which the
 * account signs. Run that one through `execute`, as the current key. The later
 * ones, if any, go in its `after` or in other transactions.
 *
 * The new key does not sign, so make sure that it can: an account whose key is
 * lost is lost.
 */
export function migrate(payer: PublicKey, signer: VectorSigner): TransactionInstruction[] {
  const [{ programId, keys, data }, ...later] = initialize(payer, signer);
  const first = new TransactionInstruction({
    programId,
    keys: keys.map((key, i) => (i === 1 ? { ...key, isSigner: true } : key)),
    data: concatBytes(Uint8Array.of(VectorInstruction.Migrate), data.subarray(1)),
  });
  return [first, ...later];
}
