//! The program's two accounts, as its SDK defines them, and what their first
//! nonces are made from.

use pinocchio::{error::ProgramError, sysvars::slot_hashes};

pub use blueshift_vector_sdk::{NonceAccount, VectorAccount, VECTOR_SEED};

/// Returns the newest entry of the slot hashes sysvar: a slot (u64) and its
/// hash. It is the same for every instruction in a slot and different in the
/// next.
pub fn latest_slot_hash() -> Result<[u8; 40], ProgramError> {
    let mut entry = [0; 40];
    // The entries start after the sysvar's 8-byte length.
    slot_hashes::fetch_into(&mut entry, 8)?;
    Ok(entry)
}

/// What a nonce account's first nonce hashes first:
/// `SHA256("nonce" || address || latest slot hash)`.
pub const NONCE_TAG: &[u8] = b"nonce";
