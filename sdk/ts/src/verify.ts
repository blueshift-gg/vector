/**
 * Check `advance` signatures offline, the way the programs will: every
 * signer of an assembled transaction ({@link verifyAdvanceTransaction}),
 * vector accounts and nonce accounts alike. Each signature is checked by its
 * scheme's own `verify`.
 */
import {
  PublicKey,
  Transaction,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";

import { NEVER_EXPIRES, readU64LE, VALID_UNTIL_LEN } from "./bytes.js";
import {
  ADVANCE_DISCRIMINATOR,
  MalformedSignatureError,
  PROGRAM_ID,
  RejectedError,
  Scheme,
  VectorError,
  VerifyError,
  findVectorPda,
  signedNonce,
} from "./scheme.js";
import { signerDigest, transactionMessage } from "./digest.js";

// ── Errors ───────────────────────────────────────────────────────────

/** The signature does not verify over the recomputed digest. */
export class SignatureVerificationError extends VerifyError {}

/** The transaction's `validUntil` slot is before the slot checked against. */
export class ExpiredError extends VerifyError {}

const SIGNATURE_INVALID =
  "signature does not verify over the recomputed advance digest — the " +
  "signed payload differs from this instruction layout, nonce, or identity";

/** What a verifier knows of a vector account an `advance` lists. */
export type VectorState = {
  scheme: Scheme;
  /** The identity the account was created with. */
  identity: Uint8Array;
  /** Its current nonce: the first 32 bytes of its account data. */
  nonce: Uint8Array;
  /**
   * What it stores now after its header, when that is not the identity:
   * Winternitz and XMSS. For ML-DSA-44, the public key, and required.
   */
  current?: Uint8Array;
};

/** What a verifier knows of a nonce account an `advance` lists. */
export type NonceAccountState = {
  address: PublicKey;
  /** Its current nonce: the first 32 bytes of its account data. */
  nonce: Uint8Array;
  /** The vector account it belongs to. */
  vector: PublicKey;
};

/** One signer of an assembled `advance`, checked. */
export type SignerResult = {
  /** The vector account. */
  vector: PublicKey;
  /** The nonce account it signed over, if any. */
  nonceAccount?: PublicKey;
  scheme: Scheme;
  /** The last slot the transaction may land in, the one every signer signed; none if it never expires. */
  validUntil?: bigint;
  nextKey?: Uint8Array;
  signature: Uint8Array;
  /** What the signature is over (after `signedMessage`), and the next nonce. */
  digest: Uint8Array;
  /** Whose nonce moves to `digest`: the nonce account's, or the vector's own. */
  moves: PublicKey;
  /** The signature verifies. */
  ok: boolean;
  /** Why it does not, if so. */
  error?: VerifyError;
};

export type VerifiedAdvance = {
  /** Where the `advance` is among the transaction's instructions. */
  advanceIndex: number;
  /** One per signer, in the order of the `advance`. */
  signers: SignerResult[];
  /** Every signer's signature verifies (and none is expired, given a `slot`). */
  ok: boolean;
};

/**
 * Verify every signature of an assembled transaction's first `advance`, as
 * the programs would: it recomputes the message from the transaction as it
 * stands, then each signer's digest from the nonce its account holds, and
 * checks each signer's `Verify` right before the advance. This is what a
 * relayer checks before it pays the fee.
 *
 * `transaction` is a V1 (or legacy) `VersionedTransaction`, a legacy
 * `Transaction`, the serialized bytes of either, or its instructions;
 * `feePayer` is read from a transaction, and otherwise given. A v0
 * transaction with address lookup tables cannot be read offline
 * (decompiling it throws): pass its instructions and fee payer. `vectors` and
 * `nonceAccounts` are what the `advance` lists, with their nonces as the
 * chain holds them (an account the `advance` lists that is in neither is an
 * error). A nonce account is read as belonging to the vector listed just
 * before it.
 *
 * Failures of one signature are in its result; a transaction that is not a
 * well-formed `advance` throws. Pass `slot` to also refuse an expired
 * `validUntil`. A vector is listed once. A Winternitz or XMSS vector's
 * `current` is what it stores now, and it signs over its own nonce: the
 * program refuses any other.
 */
export function verifyAdvanceTransaction(params: {
  transaction: VersionedTransaction | Transaction | Uint8Array | TransactionInstruction[];
  vectors: VectorState[];
  nonceAccounts?: NonceAccountState[];
  feePayer?: PublicKey;
  slot?: bigint | number;
}): VerifiedAdvance {
  const { transaction, vectors, nonceAccounts = [], slot } = params;
  let instructions: TransactionInstruction[];
  let feePayer = params.feePayer;
  if (Array.isArray(transaction)) {
    instructions = transaction;
  } else if (transaction instanceof Transaction) {
    instructions = transaction.instructions;
    feePayer ??= transaction.feePayer ?? undefined;
  } else {
    const versioned =
      transaction instanceof Uint8Array ? VersionedTransaction.deserialize(transaction) : transaction;
    const decompiled = TransactionMessage.decompile(versioned.message);
    instructions = decompiled.instructions;
    feePayer ??= decompiled.payerKey;
  }

  const advanceIndex = instructions.findIndex(
    (ix) => ix.programId.equals(PROGRAM_ID) && ix.data[0] === ADVANCE_DISCRIMINATOR
  );
  if (advanceIndex < 0) throw new MalformedSignatureError("the transaction has no advance");
  const advance = instructions[advanceIndex];

  const vectorByAddress = new Map(
    vectors.map((vector) => [findVectorPda(vector.scheme, vector.identity)[0].toBase58(), vector])
  );
  const nonceByAddress = new Map(nonceAccounts.map((n) => [n.address.toBase58(), n]));

  // Accounts: every vector, each optionally followed by its nonce account,
  // then the instructions sysvar.
  const listed = advance.keys.slice(0, -1);
  if (listed.length === 0) throw new MalformedSignatureError("the advance lists no signer");
  const entries: { vector: VectorState; vectorAddress: PublicKey; nonce?: NonceAccountState }[] = [];
  for (const { pubkey } of listed) {
    const address = pubkey.toBase58();
    const vector = vectorByAddress.get(address);
    if (vector) {
      entries.push({ vector, vectorAddress: pubkey });
      continue;
    }
    const nonce = nonceByAddress.get(address);
    const last = entries[entries.length - 1];
    if (!nonce || !last || last.nonce || !nonce.vector.equals(last.vectorAddress)) {
      throw new MalformedSignatureError(
        `the advance lists ${address}, which is neither a known vector account nor a ` +
          "nonce account of the vector before it"
      );
    }
    last.nonce = nonce;
  }

  // The data is the expiry, which the message covers, and nothing else.
  if (advance.data.length !== 1 + VALID_UNTIL_LEN) {
    throw new MalformedSignatureError("the advance's data is not its discriminator and validUntil");
  }
  const last = readU64LE(advance.data, 1);
  const validUntil = last === NEVER_EXPIRES ? undefined : last;

  // The `Verify`s are the instructions right before the advance, one for
  // each signer, in order.
  const first = advanceIndex - entries.length;
  if (first < 0) {
    throw new MalformedSignatureError("the advance has fewer instructions before it than signers");
  }
  const message = transactionMessage(instructions, advanceIndex, entries.length, feePayer);

  const signers = entries.map(({ vector, vectorAddress, nonce }, i): SignerResult => {
    const { scheme, identity } = vector;
    const verify = instructions[first + i];
    if (!verify.programId.equals(scheme.verifier) || !verify.keys[0]?.pubkey.equals(vectorAddress)) {
      throw new MalformedSignatureError(
        `instruction ${first + i} is not the Verify of ${vectorAddress.toBase58()} by its verifier`
      );
    }
    // `0 || signature`, or `1 || nextKey || signature`.
    const rotates = verify.data[0];
    const body = 1 + (rotates === 1 ? identity.length : 0);
    if (rotates > 1 || verify.data.length < body) {
      throw new MalformedSignatureError(`instruction ${first + i} is not laid out as a Verify`);
    }
    const nextKey = rotates === 1 ? verify.data.subarray(1, body) : undefined;
    const signature = verify.data.subarray(body);

    const moves = nonce ? nonce.address : vectorAddress;
    const signedOver = nonce ? signedNonce(nonce.nonce, vector.nonce) : vector.nonce;
    const digest = signerDigest(message, signedOver, vectorAddress, { nextKey });
    // Its verifier makes that digest from the `Verify`'s accounts, so they
    // are the vector, the message, and the nonce account the advance lists.
    // No signature covers a `Verify`, so the message is read-only.
    const accounts = [vectorAddress, new PublicKey(message), ...(nonce ? [nonce.address] : [])];
    const onItsAccounts =
      verify.keys.length === accounts.length &&
      accounts.every((account, at) => verify.keys[at].pubkey.equals(account)) &&
      !verify.keys[1].isWritable;

    // As the two programs: the Vector program's rules, then the scheme's
    // verifier, on what the account stores now.
    const refused = (): VerifyError | undefined => {
      if (slot !== undefined && validUntil !== undefined && BigInt(slot) > validUntil) {
        return new ExpiredError(`the transaction is valid until slot ${validUntil}, past ${slot}`);
      }
      if (!onItsAccounts) return new SignatureVerificationError(SIGNATURE_INVALID);
      if (listed.filter(({ pubkey }) => pubkey.equals(vectorAddress)).length !== 1) {
        return new RejectedError(VectorError.ListedTwice, "an account is listed once in an advance");
      }
      if (nextKey && nonce) {
        return new RejectedError(
          VectorError.KeyRotates,
          "an account whose key changes signs over its own nonce"
        );
      }
      // A scheme's library may throw where it finds no signature.
      try {
        const entry = { digest, nextKey, signature };
        if (scheme.verify(vector.current ?? identity, entry, identity)) return undefined;
      } catch (error) {
        if (error instanceof VerifyError) return error;
      }
      return new SignatureVerificationError(SIGNATURE_INVALID);
    };
    const error = refused();
    return {
      vector: vectorAddress,
      nonceAccount: nonce?.address,
      scheme,
      validUntil,
      nextKey,
      signature,
      digest,
      moves,
      ok: !error,
      error,
    };
  });
  return { advanceIndex, signers, ok: signers.every((signer) => signer.ok) };
}
