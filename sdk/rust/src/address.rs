//! The addresses of a vector account and of its system account.

use sha2::{Digest, Sha256};
use solana_address::Address;

use crate::{ID, VECTOR_SEED};

/// The vector account of a verifier and the identity it is created with, and
/// its bump. Seeds: `["vector", sha256(verifier || identity)]`.
pub fn find_vector_pda(verifier: &Address, identity: &[u8]) -> (Address, u8) {
    let seed = Sha256::new()
        .chain_update(verifier)
        .chain_update(identity)
        .finalize();
    Address::find_program_address(&[VECTOR_SEED, &seed], &ID)
}

/// The system account of a vector account, and its bump. Seeds: `[vector]`. It
/// belongs to the System program, and the vector's key signs for it.
pub fn find_system_pda(vector: &Address) -> (Address, u8) {
    Address::find_program_address(&[vector.as_ref()], &ID)
}
