//! The DKKW25 Winternitz verifier for Vector adapter accounts.
//!
//! A key signs once, so every `Advance` replaces it: the identity is the
//! key that signs next, and the entry's next key takes its place. What is
//! signed is the SHA-256 of `"vector:" || digest`.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_nostd_sha256::hash;
use solana_winternitz::{Signature, VerifyingKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use vector_verifier::{signed, Entry, Lengths};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

// A placeholder until the program has its deployment key.
declare_id!("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/// Length of the identity: the key that signs next.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN;

/// What an account of this verifier stores as its lengths.
pub const LENGTHS: Lengths = Lengths {
    next_key: PUBLIC_KEY_LEN,
    signature: SIGNATURE_LEN,
};

/// The program's own errors, as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum WinternitzError {
    /// The next key is the key that just signed.
    KeyReused,
}

impl From<WinternitzError> for ProgramError {
    fn from(error: WinternitzError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// `Verify`, the program's one instruction: see [`vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_verifier::verify(accounts, instruction_data, LENGTHS, verify)
}

/// Check that the key `identity` signed `entry`'s digest, and that the next
/// key is another: the same key again would sign a second time.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // Both are read in place: a signature is too big for the stack.
    let key =
        VerifyingKey::ref_from_bytes(identity).map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    key.verify(&hash(&signed(entry.digest)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;
    if entry.next_key == identity {
        return Err(WinternitzError::KeyReused.into());
    }
    Ok(())
}
