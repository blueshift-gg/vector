//! Ed25519, through its verifier program: the identity is the 32-byte
//! public key, and a signature is over `"vector:" || message`.

use crate::signed;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use solana_address::Address;
use vector_ed25519::IDENTITY_LEN;

/// Ed25519. The identity is the 32-byte public key.
pub const ED25519: Address = vector_ed25519::ID;

/// 32-byte Ed25519 public key (the identity) for a signing key.
pub fn ed25519_pubkey(signing_key: &SigningKey) -> [u8; IDENTITY_LEN] {
    signing_key.verifying_key().to_bytes()
}

/// Sign an advance's message ([`advance_message`](crate::advance_message))
/// with an Ed25519 key: `"vector:" || message`.
pub fn sign_message_ed25519(signing_key: &SigningKey, message: &[u8; 32]) -> [u8; 64] {
    signing_key.sign(&signed(message)).to_bytes()
}
