import { PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY } from "@solana/web3.js";

import { concatBytes, exactly, sha256 } from "../bytes.js";
import { signedHash, vectorSigner, type SignBytes, type VectorSigner } from "../signer.js";

/** Length of a Winternitz public key. */
export const WINTERNITZ_PUBLIC_KEY_LEN = 41;

/** Length of a Winternitz signature. */
export const WINTERNITZ_SIGNATURE_LEN = 849;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum WinternitzError {
  /** The next key is the key that just signed. */
  KeyReused = 0,
}

/** The Winternitz verifier. */
export const WINTERNITZ = new PublicKey("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/** The identity of a Winternitz key: its SHA-256. */
export const winternitzIdentity = (publicKey: Uint8Array): Uint8Array =>
  sha256(exactly(WINTERNITZ_PUBLIC_KEY_LEN, publicKey, "A Winternitz public key"));

/**
 * The signer of `publicKey`. `nextKey` is the public key that signs after it:
 * the `Verify` names its SHA-256, so the digest covers it, and the `Advance`
 * stores it. The account is that of `publicKey`: for a later key, give it the
 * account's address with `atAddress`.
 *
 * `sign` is the key's, of the 32-byte digest it is given. Use one that records
 * the key as used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-winternitz/signer`, and never a copy of its key file.
 * The signature spends the key even if the transaction never lands: send the
 * same one again, and never sign another digest with that key.
 */
export function winternitzSigner(
  publicKey: Uint8Array,
  nextKey: Uint8Array,
  sign: SignBytes
): VectorSigner {
  const key = exactly(WINTERNITZ_PUBLIC_KEY_LEN, publicKey, "A Winternitz public key");
  return vectorSigner({
    verifier: WINTERNITZ,
    identity: winternitzIdentity(key),
    // `Verify` data: the key, then the signature.
    signatureLength: WINTERNITZ_PUBLIC_KEY_LEN + WINTERNITZ_SIGNATURE_LEN,
    next: winternitzIdentity(nextKey),
    accounts: [SYSVAR_INSTRUCTIONS_PUBKEY],
    sign: async (digest) => concatBytes(key, await sign(signedHash(digest))),
  });
}
