import { PublicKey } from "@solana/web3.js";

import { exactly } from "../../src/bytes.js";
import { verifierKey, type Key } from "../../src/key.js";

/** Length of an Ed25519 signature. */
export const ED25519_SIGNATURE_LEN = 64;

/** The Ed25519 verifier. */
export const ED25519 = new PublicKey("ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG");

/** A 32-byte public key. Its private key signs the message as any Ed25519 key or wallet does. */
export function ed25519(publicKey: Uint8Array): Key {
  return verifierKey({
    verifier: ED25519,
    signatureLength: ED25519_SIGNATURE_LEN,
    identity: exactly(32, publicKey, "An Ed25519 public key"),
  });
}
