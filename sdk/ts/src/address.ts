/** The addresses of a vector account and of its system account. Internal: an account holds its own. */
import { PublicKey } from "@solana/web3.js";

import { PROGRAM_ID } from "./account.js";
import { sha256 } from "./bytes.js";

const utf8 = new TextEncoder();

/**
 * The vector account of `verifier` and the identity it is created with, and
 * its bump. Seeds: `["vector", sha256(verifier || identity)]`.
 */
export const findVectorPda = (verifier: PublicKey, identity: Uint8Array) =>
  findPda(utf8.encode("vector"), sha256(verifier.toBytes(), identity));

/**
 * The system account of `vector`, and its bump. Seeds: `[vector]`. It belongs
 * to the System program, and the vector's key signs for it.
 */
export const findSystemPda = (vector: PublicKey) => findPda(vector.toBytes());

/**
 * `@solana/web3.js` 3 derives addresses only asynchronously, and an account is
 * made synchronously. Same algorithm: the first bump from 255 down whose hash
 * is off the ed25519 curve.
 */
function findPda(...seeds: Uint8Array[]): [PublicKey, number] {
  for (let bump = 255; bump >= 0; bump--) {
    const hash = sha256(
      ...seeds,
      Uint8Array.of(bump),
      PROGRAM_ID.toBytes(),
      utf8.encode("ProgramDerivedAddress")
    );
    if (!PublicKey.isOnCurve(hash)) return [new PublicKey(hash), bump];
  }
  throw new Error("No bump gives an address");
}
