/**
 * Falcon-512, through its verifier program. The key is the 897-byte wire
 * public key, and the identity {@link falcon512Identity} of it: the account
 * stores the key prepared ({@link falcon512Prepare}), so that verifying does
 * not redo its NTT.
 *
 * The verifier expects the compressed detached signature, zero-padded to 666
 * bytes: noble's `falcon512`, not `falcon512padded`, which is another format.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { falcon512 as nobleFalcon } from "@noble/post-quantum/falcon.js";

import { Lengths, Scheme, adapterIdentity, adapterScheme } from "../scheme.js";
import {
  adapterSignature,
  createInitializeInstruction,
  createAdvanceInstruction,
} from "../instructions.js";
import { advanceVectorDigest, signedMessage } from "../digest.js";
import { readU16LE, writeU16LE } from "../bytes.js";

/** Falcon-512 secret key length (`@noble/post-quantum` encoding). */
export const FALCON_SECRET_KEY_LEN = 1281;

/** The Falcon-512 verifier program. */
export const FALCON512_VERIFIER = new PublicKey("EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ");

const LENGTHS: Lengths = { nextKey: 0, signature: 666 };

/** Length of the wire public key: a header byte, then 512 coefficients of 14 bits. */
export const FALCON_PUBLIC_KEY_LEN = 897;
/** Length of the prepared public key: 512 coefficients, u16 LE. */
export const FALCON_PREPARED_KEY_LEN = 1024;

/** Falcon-512. The identity is {@link falcon512Identity} of the wire public key. */
// Checked against the programs by `fixtures/program.json`.
export const FALCON512: Scheme = adapterScheme(FALCON_PREPARED_KEY_LEN, LENGTHS);

// ── The prepared key ─────────────────────────────────────────────────
//
// As `solana-falcon512`'s `prepare_pubkey`: the key's polynomial `h` in
// Z_q[x]/(x^N + 1), evaluated at the N odd powers of `PSI` in bit-reversed
// order, each times 1/N. Checked against it by `fixtures/vectors.json`.

const N = 512;
const Q = 12289;
const PUBLIC_KEY_HEADER = 0x09;

function pow(base: number, exponent: number): number {
  let result = 1;
  for (; exponent > 0; exponent >>= 1) {
    if (exponent & 1) result = (result * base) % Q;
    base = (base * base) % Q;
  }
  return result;
}

const indices = Array.from({ length: N }, (_, i) => i);
/** The smallest `psi` with `psi^N = -1 mod Q`: a primitive 2N-th root of unity. */
const PSI = indices.find((psi) => pow(psi, N) === Q - 1)!;
const N_INV = pow(N, Q - 2);
const bitReversed = (i: number) => parseInt(i.toString(2).padStart(9, "0").split("").reverse().join(""), 2);
/** Where each prepared coefficient evaluates the key. */
const ROOTS = indices.map((i) => pow(PSI, 2 * bitReversed(i) + 1));

/** `sum(coefficients[j] * x^j) mod Q`. */
function evaluate(coefficients: number[], x: number): number {
  return coefficients.reduceRight((sum, coefficient) => (sum * x + coefficient) % Q, 0);
}

/**
 * The prepared form of a 897-byte wire public key, which its account
 * stores. Throws for a key that is not one.
 */
export function falcon512Prepare(wirePubkey: Uint8Array): Uint8Array {
  if (wirePubkey.length !== FALCON_PUBLIC_KEY_LEN || wirePubkey[0] !== PUBLIC_KEY_HEADER) {
    throw new Error("Not a Falcon-512 public key");
  }
  // 14 bits a coefficient, big-endian.
  const bits = Array.from(wirePubkey.subarray(1), (byte) => byte.toString(2).padStart(8, "0")).join("");
  const h = indices.map((i) => parseInt(bits.slice(14 * i, 14 * i + 14), 2));
  if (h.some((coefficient) => coefficient >= Q)) {
    throw new Error("Not a Falcon-512 public key");
  }
  const prepared = new Uint8Array(FALCON_PREPARED_KEY_LEN);
  ROOTS.forEach((root, i) => writeU16LE(prepared, (evaluate(h, root) * N_INV) % Q, 2 * i));
  return prepared;
}

/** The wire public key of a prepared one: {@link falcon512Prepare}, undone. */
export function falcon512WirePubkey(prepared: Uint8Array): Uint8Array {
  if (prepared.length !== FALCON_PREPARED_KEY_LEN) {
    throw new Error("Not a prepared Falcon-512 public key");
  }
  const values = indices.map((i) => readU16LE(prepared, 2 * i));
  if (values.some((value) => value >= Q)) {
    throw new Error("Not a prepared Falcon-512 public key");
  }
  // h[j] = sum(prepared[i] * ROOTS[i]^-j): the 1/N is already in.
  const inverses = ROOTS.map((root) => pow(root, Q - 2));
  const powers = inverses.map(() => 1);
  const bits = indices
    .map(() => {
      const coefficient = values.reduce((sum, value, i) => (sum + value * powers[i]) % Q, 0);
      inverses.forEach((inverse, i) => (powers[i] = (powers[i] * inverse) % Q));
      return coefficient.toString(2).padStart(14, "0");
    })
    .join("");
  const wire = new Uint8Array(FALCON_PUBLIC_KEY_LEN);
  wire[0] = PUBLIC_KEY_HEADER;
  for (let i = 1; i < wire.length; i++) wire[i] = parseInt(bits.slice(8 * (i - 1), 8 * i), 2);
  return wire;
}

// ── Keys, accounts and signatures ────────────────────────────────────

/** Falcon-512 keypair: 1281-byte secret + 897-byte wire pubkey. */
export interface Falcon512Keypair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/** Generate a Falcon-512 keypair (897-byte wire pubkey, 1281-byte secret). */
export function falcon512Keygen(seed?: Uint8Array): Falcon512Keypair {
  const kp = seed ? nobleFalcon.keygen(seed) : nobleFalcon.keygen();
  return {
    secretKey: Uint8Array.from(kp.secretKey),
    publicKey: Uint8Array.from(kp.publicKey),
  };
}

/** Derive the 897-byte Falcon-512 wire pubkey from a secret key. */
export function falcon512PublicKey(secretKey: Uint8Array): Uint8Array {
  return Uint8Array.from(nobleFalcon.getPublicKey(secretKey));
}

/**
 * The identity of the account of a Falcon-512 key: its verifier, its
 * lengths and the prepared key.
 */
export function falcon512Identity(wirePubkey: Uint8Array): Uint8Array {
  return adapterIdentity(FALCON512_VERIFIER, LENGTHS, falcon512Prepare(wirePubkey));
}

/** Initialize the vector account of a 897-byte Falcon-512 wire pubkey. */
export function createInitializeFalcon512(
  payer: PublicKey,
  wirePubkey: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, FALCON512, falcon512Identity(wirePubkey));
}

/**
 * Sign one signer's digest ({@link signerDigest}) with a Falcon-512 keypair:
 * `"vector:" || digest`, zero-padded to the 666 bytes the verifier expects,
 * after the digest. For an advance with several signers.
 */
export function signDigestFalcon512(keypair: Falcon512Keypair, digest: Uint8Array): Uint8Array {
  const detached = Uint8Array.from(nobleFalcon.sign(signedMessage(digest), keypair.secretKey));
  if (detached.length > LENGTHS.signature) {
    throw new Error(
      `Falcon-512 signature ${detached.length} B exceeds wire size ${LENGTHS.signature}`
    );
  }
  // Zero-pad the compressed detached signature to the fixed 666-byte wire
  // format `solana-falcon512` reads (matches PQClean's `CRYPTO_BYTES`).
  const signature = new Uint8Array(LENGTHS.signature);
  signature.set(detached, 0);
  return adapterSignature(digest, signature);
}

/**
 * Sign an advance with a Falcon-512 keypair. The account's `Verify`, from
 * `createVerifyInstructions`, goes between `preInstructions` and it.
 */
export function signAdvanceInstructionFalcon512(
  keypair: Falcon512Keypair,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction {
  const identity = falcon512Identity(keypair.publicKey);
  const digest = advanceVectorDigest(
    FALCON512,
    nonce,
    identity,
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );

  return createAdvanceInstruction(
    FALCON512,
    identity,
    signDigestFalcon512(keypair, digest),
    validUntil
  );
}
