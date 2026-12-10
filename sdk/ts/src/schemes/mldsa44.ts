/**
 * ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
 *
 * Verifying against the 1,312-byte public key expands it first, so the
 * account stores the key already expanded, {@link mldsa44Identity}: 20,544
 * bytes, which the verifier expands on chain as the account is created
 * ({@link createInitializeMlDsa44}).
 */
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { shake256 } from "@noble/hashes/sha3";
import { genCrystals, XOF128 } from "@noble/post-quantum/_crystals.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

import { Scheme, checkEntry } from "../scheme.js";
import { createInitializeFromInstructions, createMultiAdvanceInstructions } from "../instructions.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";
import { bytesEqual } from "../bytes.js";

/** ML-DSA-44 secret key length (FIPS 204 Table 2). */
export const MLDSA44_SECRET_KEY_LEN = 2560;
/** ML-DSA-44 public key length. */
export const MLDSA44_PUBLIC_KEY_LEN = 1312;
/** Length of the identity: the prepared key. */
export const MLDSA44_IDENTITY_LEN = 20544;
/** Length of a signature. */
export const MLDSA44_SIGNATURE_LEN = 2420;

/** The ML-DSA-44 verifier program. */
export const MLDSA44_VERIFIER = new PublicKey("8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x");

/**
 * ML-DSA-44. The identity is {@link mldsa44Identity} of the public key.
 * Offline, its check takes the public key itself, a signer's `current`:
 * a prepared key does not give the public key back.
 */
export const MLDSA44: Scheme = {
  verifier: MLDSA44_VERIFIER,
  verify(publicKey, entry, identity) {
    checkEntry({ key: MLDSA44_PUBLIC_KEY_LEN, signature: MLDSA44_SIGNATURE_LEN }, publicKey, entry);
    // The empty context, as on chain.
    return (
      bytesEqual(mldsa44Identity(publicKey), identity) &&
      ml_dsa44.verify(entry.signature, signedMessage(entry.digest), publicKey)
    );
  },
};

// ── The prepared key ─────────────────────────────────────────────────
//
// As `solana-ml-dsa`'s `PreparedVerifyingKey`: for each of the K rows and
// each of the N coefficients, five u32 LE, `A[i][0..4]` (FIPS 204 ExpandA)
// and `NTT(t1[i] * 2^D)`, each times `-f`, a factor its verifier's inverse
// transform leaves out; then `tr`, the 64-byte hash of the public key.
// Checked against it by `test/verify.test.ts` and `fixtures/vectors.json`.

const N = 256;
const Q = 8380417;
const D = 13;
const K = 4;
const L = 4;
const TR_LEN = 64;
const T1_LEN = 320;
/** `f = 2^64 / 256 mod Q` (`INVNTT_SCALE` in `solana-ml-dsa`). */
const F = 41978;
const ROW_LEN = N * (L + 1) * 4;

type Poly = Int32Array;
const crystals = genCrystals<Poly>({
  N,
  Q,
  F: 8347681, // 256^-1 mod Q
  ROOT_OF_UNITY: 1753,
  newPoly: (n) => new Int32Array(n),
  isKyber: false,
  brvBits: 8,
});
const { mod, NTT } = crystals;
const same = (n: number) => n;
const t1Coder = crystals.bitsCoder(10, { encode: same, decode: same });

/** FIPS 204 Algorithm 30, `RejNTTPoly`. */
function rejNttPoly(block: () => Uint8Array): Poly {
  const poly = new Int32Array(N);
  for (let j = 0; j < N; ) {
    const bytes = block();
    for (let i = 0; j < N && i + 3 <= bytes.length; i += 3) {
      const t = (bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16)) & 0x7fffff;
      if (t < Q) poly[j++] = t;
    }
  }
  return poly;
}

/**
 * The identity of the account of an ML-DSA-44 key: the public key prepared.
 */
export function mldsa44Identity(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== MLDSA44_PUBLIC_KEY_LEN) {
    throw new Error(`ML-DSA-44 public key must be ${MLDSA44_PUBLIC_KEY_LEN} bytes`);
  }
  const identity = new Uint8Array(MLDSA44_IDENTITY_LEN);
  const view = new DataView(identity.buffer);
  const xof = XOF128(publicKey.subarray(0, 32));
  for (let i = 0; i < K; i++) {
    const row: Poly[] = [];
    for (let j = 0; j < L; j++) row.push(rejNttPoly(xof.get(j, i)));
    const t1 = t1Coder.decode(publicKey.subarray(32 + i * T1_LEN, 32 + (i + 1) * T1_LEN));
    row.push(NTT.encode(t1.map((coefficient) => coefficient << D)));
    for (let k = 0; k < N; k++) {
      row.forEach((poly, column) =>
        view.setUint32(i * ROW_LEN + (k * (L + 1) + column) * 4, mod(mod(poly[k]) * (Q - F)), true)
      );
    }
  }
  identity.set(shake256(publicKey, { dkLen: TR_LEN }), K * ROW_LEN);
  return identity;
}

// ── Keys and signing ─────────────────────────────────────────────────

/** ML-DSA-44 keypair: 2,560-byte secret + 1,312-byte public key. */
export interface MlDsa44Keypair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** Generate an ML-DSA-44 keypair (FIPS 204 Algorithm 1; 32-byte seed). */
export function mldsa44Keygen(seed?: Uint8Array): MlDsa44Keypair {
  const kp = seed ? ml_dsa44.keygen(seed) : ml_dsa44.keygen();
  return {
    secretKey: Uint8Array.from(kp.secretKey),
    publicKey: Uint8Array.from(kp.publicKey),
  };
}

/** Derive the 1,312-byte public key from a secret key. */
export function mldsa44PublicKey(secretKey: Uint8Array): Uint8Array {
  return Uint8Array.from(ml_dsa44.getPublicKey(secretKey));
}

/**
 * Initialize an ML-DSA-44 vector account, in one transaction that `payer`
 * and `scratch` sign: the verifier prepares the key into `scratch`, a new
 * account, `initialize` copies it from there, and the verifier closes
 * `scratch`, back to `payer`. `lamports` is the rent for
 * {@link MLDSA44_IDENTITY_LEN} bytes, which `payer` holds again afterwards.
 * It takes about 1.1M compute units.
 */
export function createInitializeMlDsa44(
  payer: PublicKey,
  scratch: PublicKey,
  lamports: number,
  publicKey: Uint8Array
): TransactionInstruction[] {
  const scratchSigns = { pubkey: scratch, isSigner: true, isWritable: true };
  return [
    SystemProgram.createAccount({
      fromPubkey: payer,
      newAccountPubkey: scratch,
      lamports,
      space: MLDSA44_IDENTITY_LEN,
      programId: MLDSA44_VERIFIER,
    }),
    // `Prepare`: the public key.
    new TransactionInstruction({ programId: MLDSA44_VERIFIER, keys: [scratchSigns], data: Buffer.from(publicKey) }),
    ...createInitializeFromInstructions(payer, MLDSA44, mldsa44Identity(publicKey), scratch),
    // `Close`: no data.
    new TransactionInstruction({
      programId: MLDSA44_VERIFIER,
      keys: [scratchSigns, { pubkey: payer, isSigner: false, isWritable: true }],
      data: Buffer.alloc(0),
    }),
  ];
}

/**
 * Sign one signer's digest (`signerDigest`) with an ML-DSA-44 keypair:
 * `"vector:" || digest`, empty context. For an advance with several signers.
 */
export function signDigestMlDsa44(keypair: MlDsa44Keypair, digest: Uint8Array): Uint8Array {
  return Uint8Array.from(ml_dsa44.sign(signedMessage(digest), keypair.secretKey));
}

/**
 * Sign an advance with an ML-DSA-44 keypair (empty context): its `Verify`, then the advance, to put
 * together after `preInstructions`. Put any passthrough among
 * `preInstructions` or `postInstructions`, so the signature covers it. The
 * 2,420-byte signature needs a V1 transaction.
 * @param keypair ML-DSA-44 keypair
 * @param validUntil last slot the signature may land in; default never expires
 */
export function signAdvanceInstructionsMlDsa44(
  keypair: MlDsa44Keypair,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const identity = mldsa44Identity(keypair.publicKey);
  const digest = advanceVectorDigest(
    MLDSA44,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signDigestMlDsa44(keypair, digest);
  return createMultiAdvanceInstructions([{ scheme: MLDSA44, identity, digest, signature }], validUntil);
}
