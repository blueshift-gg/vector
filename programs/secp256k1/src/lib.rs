//! The plain secp256k1 ECDSA verifier for Vector adapter accounts.
//!
//! The identity is the 33-byte sec1-compressed public key. A signature is
//! the 64-byte `(r, s)`, with no recovery, over the SHA-256 of `"vector:" ||
//! digest`. `Initialize` stores the key as given: one that is not a
//! compressed point of the curve never verifies.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_secp256k1::{CompressedPoint, Secp256k1Point};
use solana_secp256k1_ecdsa::{hash::sha256::Sha256, Secp256k1EcdsaSignature};
use vector_verifier::{signed, Entry, Lengths};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

// A placeholder until the program has its deployment key.
declare_id!("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

/// Length of the identity: the compressed public key.
pub const IDENTITY_LEN: usize = CompressedPoint::SIZE;

/// What an account of this verifier stores as its lengths: the key never
/// changes.
pub const LENGTHS: Lengths = Lengths {
    next_key: 0,
    signature: 64,
};

/// `Verify`, the program's one instruction: see [`vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s digest. The key never
/// changes, so an entry with a next key is refused.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The prefix is checked here: without it, `0x00 || x` would pass as the
    // even point at `x`.
    let key = identity
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let key = CompressedPoint::try_from_sec1_bytes(key)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;
    let signature = entry
        .signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if !entry.next_key.is_empty() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Secp256k1EcdsaSignature(signature)
        .verify::<Sha256, CompressedPoint>(&signed(entry.digest), key)
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
