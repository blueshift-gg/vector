/**
 * Falcon-512, through its verifier program. The key is the 897-byte wire
 * public key, and the identity {@link falcon512Identity} of it: the account
 * stores the key prepared, so that verifying does not redo its NTT.
 *
 * The verifier expects the compressed detached signature, zero-padded to 666
 * bytes: noble's `falcon512`, not `falcon512padded`, which is another format.
 */
import { PublicKey } from "@solana/web3.js";

import { view } from "../bytes.js";
import { signed, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** Length of the wire public key: a header byte, then 512 coefficients of 14 bits. */
export const FALCON512_PUBLIC_KEY_LEN = 897;
/** Length of the identity: the prepared public key, 512 coefficients, u16 LE. */
export const FALCON512_IDENTITY_LEN = 1024;
/** Length of a signature: the compressed form, zero-padded. */
export const FALCON512_SIGNATURE_LEN = 666;

/** Falcon-512. The identity is {@link falcon512Identity} of the wire public key. */
export const FALCON512 = new PublicKey("Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb");

// ── The prepared key ─────────────────────────────────────────────────
//
// As `solana-falcon512`'s `prepare_pubkey`: the key's polynomial `h` in
// Z_q[x]/(x^N + 1), evaluated at the N odd powers of `PSI` in bit-reversed
// order, each times 1/N. Checked against it on chain by
// `test/falcon512.e2e.test.ts`.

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
/** Where each prepared coefficient evaluates the key: the odd powers of `PSI`, by `i` with its 9 bits reversed. */
const ROOTS = indices.map((i) => {
  const reversed = parseInt([...i.toString(2).padStart(9, "0")].reverse().join(""), 2);
  return pow(PSI, 2 * reversed + 1);
});

/**
 * The identity of the account of a 897-byte wire public key: its prepared
 * form, which the account stores. Throws for a key that is not one.
 */
export function falcon512Identity(wirePubkey: Uint8Array): Uint8Array {
  if (wirePubkey.length !== FALCON512_PUBLIC_KEY_LEN || wirePubkey[0] !== PUBLIC_KEY_HEADER) {
    throw new Error("Not a Falcon-512 public key");
  }
  // 14 bits a coefficient, big-endian.
  const bits = Array.from(wirePubkey.subarray(1), (byte) => byte.toString(2).padStart(8, "0")).join("");
  const h = indices.map((i) => parseInt(bits.slice(14 * i, 14 * i + 14), 2));
  if (h.some((coefficient) => coefficient >= Q)) {
    throw new Error("Not a Falcon-512 public key");
  }
  const prepared = new Uint8Array(FALCON512_IDENTITY_LEN);
  ROOTS.forEach((root, i) => {
    const value = h.reduceRight((sum, coefficient) => (sum * root + coefficient) % Q, 0);
    view(prepared).setUint16(2 * i, (value * N_INV) % Q, true);
  });
  return prepared;
}

/**
 * The signer of an 897-byte wire public key. `sign` signs the bytes it is
 * given: the compressed detached signature, padded or not.
 */
export function falcon512Signer(publicKey: Uint8Array, sign: SignBytes): VectorSigner {
  return vectorSigner({
    verifier: FALCON512,
    signatureLength: FALCON512_SIGNATURE_LEN,
    identity: falcon512Identity(publicKey),
    sign: async (digest) => {
      const detached = await sign(signed(digest));
      if (detached.length > FALCON512_SIGNATURE_LEN) {
        throw new Error("The signature is longer than the verifier reads");
      }
      const signature = new Uint8Array(FALCON512_SIGNATURE_LEN);
      signature.set(detached);
      return signature;
    },
  });
}
