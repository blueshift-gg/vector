//! The Ed25519 verifier for Vector accounts. See [`solana_vector_verifier`].
//!
//! The identity is the 32-byte public key. A signature is the 64-byte
//! `(R, s)`, over `"vector:" || digest`. `Initialize` stores the key as
//! given. One that is not a point of large order in its one canonical
//! encoding never verifies: `brine-ed25519` refuses the eight points of
//! small order, and the runtime refuses what does not decompress.
#![no_std]

use brine_ed25519::hasher::FastSha512;
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_vector_verifier::{signed, Entry, SIGNED_LEN};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    pinocchio::program_entrypoint!(super::process_instruction);
    // Nothing allocates: every buffer is on the stack. An allocation panics.
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

pub use solana_vector_ed25519_sdk::{ID, IDENTITY_LEN, SIGNATURE_LEN};

/// `Verify`, the program's one instruction: see [`solana_vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    solana_vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s digest.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let key: &[u8; IDENTITY_LEN] = identity
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = entry
        .signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    signed_by(&Address::from(*key), signature, &signed(entry.message))
        .map_err(|_| ProgramError::MissingRequiredSignature)
}

// Out of line: inlined into its caller, it makes a function longer than an
// SBF branch can cross.
#[inline(never)]
fn signed_by(
    key: &Address,
    signature: &[u8; SIGNATURE_LEN],
    signed: &[u8; SIGNED_LEN],
) -> ProgramResult {
    brine_ed25519::verify::<FastSha512>(key, signature, &[signed])
}
