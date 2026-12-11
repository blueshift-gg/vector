//! Plain secp256k1 ECDSA, through its verifier program: the identity is the
//! 33-byte sec1-compressed pubkey, verified via standard ECDSA (no envelope,
//! no recovery byte).

use crate::signed;
use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use sha2::{Digest, Sha256};
use solana_address::Address;
use vector_secp256k1::IDENTITY_LEN;

/// Plain secp256k1 ECDSA. The identity is the 33-byte compressed pubkey.
pub const SECP256K1: Address = vector_secp256k1::ID;

/// 33-byte sec1-compressed secp256k1 public key (the identity).
pub fn secp256k1_compressed_pubkey(signing_key: &Secp256k1SigningKey) -> [u8; IDENTITY_LEN] {
    let encoded = signing_key.verifying_key().to_encoded_point(true);
    encoded.as_bytes().try_into().expect("a compressed point")
}

/// Sign an advance's message ([`advance_message`](crate::advance_message))
/// with a plain secp256k1 key: `r || s` over the SHA-256 of
/// `"vector:" || message`.
pub fn sign_message_secp256k1(signing_key: &Secp256k1SigningKey, message: &[u8; 32]) -> [u8; 64] {
    let (signature, _recid) = signing_key
        .sign_prehash(&Sha256::digest(signed(message)))
        .expect("secp256k1 signing failed");
    signature.to_bytes().into()
}
