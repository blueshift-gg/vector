/**
 * secp256k1 + EIP-191, through its verifier program. The identity is the
 * 20-byte Ethereum address, and what is signed is the message in a
 * personal-sign envelope.
 */
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";

import { IdentityMismatchError, MalformedSignatureError, Scheme, checkEntry } from "../scheme.js";
import { bytesEqual, concatBytes } from "../bytes.js";
import { createInitializeInstruction, createAdvanceInstructions } from "../instructions.js";
import { advanceMessage, signed } from "../message.js";

/** The EIP-191 verifier program. */
export const EIP191_VERIFIER = new PublicKey("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/** secp256k1 ECDSA in an EIP-191 envelope. The identity is the 20-byte ETH address. */
export const EIP191: Scheme = {
  verifier: EIP191_VERIFIER,
  /**
   * Recover the signer of the envelope and compare it to the address. `v` is
   * the recovery id, 0 to 3, or as wallets return it, 27 more.
   */
  verify(ethAddress, entry) {
    checkEntry({ key: 20, signature: 65 }, ethAddress, entry);
    const v = entry.signature[64] >= 27 ? entry.signature[64] - 27 : entry.signature[64];
    if (v > 3) {
      throw new MalformedSignatureError(
        `eip191: recovery byte ${entry.signature[64]} is not a valid v (expected 0..=3, or 27..=30)`
      );
    }
    const recovered = secp256k1.Signature.fromBytes(entry.signature.subarray(0, 64), "compact")
      .addRecoveryBit(v)
      .recoverPublicKey(eip191EnvelopeHash(entry.message))
      .toBytes(false);
    if (!bytesEqual(keccak_256(recovered.subarray(1)).subarray(12), ethAddress)) {
      throw new IdentityMismatchError(
        "eip191: recovered Ethereum address does not match the identity"
      );
    }
    return true;
  },
};

/** The 20-byte Ethereum address (the identity) of a private key. */
export function eip191EthAddress(privateKey: Uint8Array): Uint8Array {
  const pubkey = secp256k1.getPublicKey(privateKey, false); // uncompressed, 65 bytes
  const hash = keccak_256(pubkey.slice(1)); // remove 0x04 prefix
  return hash.slice(12, 32); // last 20 bytes
}

/** Initialize an EIP-191 vector account. `ethAddress` is the 20-byte address. */
export function createInitializeEip191(
  payer: PublicKey,
  ethAddress: Uint8Array
): TransactionInstruction {
  return createInitializeInstruction(payer, EIP191, ethAddress);
}

const EIP191_PREFIX = new TextEncoder().encode(
  "\x19Ethereum Signed Message:\n39"
);

/**
 * `keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || message)`: what
 * an EIP-191 signer actually signs. A wallet's `personal_sign` over the 39
 * bytes `"vector:" || message` ({@link signed}) signs exactly this.
 * Exported for signers that take a prehash.
 */
export function eip191EnvelopeHash(message: Uint8Array): Uint8Array {
  return keccak_256(concatBytes(EIP191_PREFIX, signed(message)));
}

/**
 * Sign an advance's message (`advanceMessage`) as `personal_sign` of
 * `"vector:" || message`: `r || s || v`, 65 bytes. For an advance with
 * several signers.
 * @param privateKey 32-byte secp256k1 private key
 */
export function signMessageEip191(privateKey: Uint8Array, message: Uint8Array): Uint8Array {
  const sig = secp256k1.sign(eip191EnvelopeHash(message), privateKey);
  // `v` is the recovery id, 0..=3; the program takes 27..=30 as the same.
  return concatBytes(sig.toCompactRawBytes(), Uint8Array.of(sig.recovery));
}

/**
 * Sign an advance with an EIP-191 (Ethereum-style) secp256k1 key: its `Verify`, then the advance, to put
 * together after `preInstructions`. Put any passthrough among
 * `preInstructions` or `postInstructions`, so the signature covers it.
 * @param privateKey 32-byte secp256k1 private key
 * @param validUntil last slot the signature may land in; default never expires
 */
export function signAdvanceInstructionsEip191(
  privateKey: Uint8Array,
  nonce: Uint8Array,
  preInstructions: TransactionInstruction[],
  postInstructions: TransactionInstruction[],
  feePayer?: PublicKey,
  validUntil?: bigint | number
): TransactionInstruction[] {
  const identity = eip191EthAddress(privateKey);
  const message = advanceMessage(
    [{ scheme: EIP191, identity, nonce }],
    preInstructions,
    postInstructions,
    feePayer,
    validUntil
  );
  const signature = signMessageEip191(privateKey, message);
  return createAdvanceInstructions(
    message,
    [{ scheme: EIP191, identity, signature }],
    validUntil
  );
}
