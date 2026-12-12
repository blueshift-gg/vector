//! The addresses of a vector account and of its system PDA, and the nonce a
//! signature over a nonce account is over.

use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::{address, Address};

use crate::{ID, VECTOR_SEED};

pub const SYSTEM_PROGRAM_ID: Address = address!("11111111111111111111111111111111");
pub const INSTRUCTIONS_SYSVAR_ID: Address = address!("Sysvar1nstructions1111111111111111111111111");

/// The PDA seed of the account of `verifier` and `identity`: the SHA-256 of
/// the verifier and the identity.
pub fn vector_seed(verifier: &Address, identity: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(verifier)
        .chain_update(identity)
        .finalize()
        .into()
}

/// Derive the canonical `(vector_pda, bump)` for a verifier and the identity
/// its account is created with: what the account first stores after its
/// header. Seeds: `["vector", sha256(verifier || identity)]`.
pub fn find_vector_pda(verifier: &Address, identity: &[u8]) -> (Address, u8) {
    Address::find_program_address(&[VECTOR_SEED, &vector_seed(verifier, identity)], &ID)
}

/// The nonce a signer signs over a nonce account, in place of its vector's
/// own: `SHA256(nonce account's nonce || vector's own nonce)`. Moving the
/// vector's own nonce changes it for every nonce account of the vector.
pub fn signed_nonce(nonce_account_nonce: &[u8; 32], vector_nonce: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(nonce_account_nonce)
        .chain_update(vector_nonce)
        .finalize()
        .into()
}

/// Derive the vector account's system PDA, `[vector]`, and its bump. It
/// belongs to the System program; a passthrough can sign as it.
pub fn find_system_pda(vector: &Address) -> (Address, u8) {
    Address::find_program_address(&[vector.as_ref()], &ID)
}
